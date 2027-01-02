# SPDX-License-Identifier: MIT
"""Generated canonical pairs and simulated retained records. No target or transfer."""

from argparse import Namespace
import gzip
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import backup
import boot_update
import final_boot
import frame_plan
from frame_wire import Expected
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import installer
from installer import sha
import measure
from measured_root import MeasuredRoot
from pack import wrap_boot
import preserve
from restore import LIMITS, installation, restore_plan
from state_spec import GUARD, StateSpec
from storage import verity_digest
from test_frame_plan import GEOMETRY, LINKS, SOURCE
import whole_return

ROWS = GEOMETRY.replace(b"16 boot", b"128 boot")
UUID = bytes(range(16))
PREFIX = 64 << 20


def pair(media: Path, measured: bool) -> tuple[Path, bytes, bytes]:
    media.mkdir()
    root = media / "root"
    data = b"B" * 8192 if measured else b"A" * 4096
    root.write_bytes(data)
    state = StateSpec(UUID.hex(), verity_digest(root), PREFIX).encode()
    (media / "state.spec").write_bytes(state)
    entries = {
        "init": b"FRICO_STATE_V2 guard verified",
        "root.spec": f"btrfs\n{len(data)}\n{sha(data).hex()}\n5\n".encode(),
        "state.spec": state,
    }
    if measured:
        selection = MeasuredRoot(len(data), sha(data).hex(), verity_digest(root))
        entries["init"] += b"\nFRICO_MEASURED_ROOT_V1 selected"
        entries["measured-root.spec"] = selection.encode()
        (media / "measured-root.spec").write_bytes(selection.encode())
    archive = encode_cpio_newc(
        [CpioEntry(k, stat.S_IFREG | 0o755, v) for k, v in entries.items()]
    )
    ramdisk = gzip.compress(archive, mtime=0)
    (media / "initramfs.gz").write_bytes(ramdisk)
    wrap_boot(media, b"K" * (8192 if measured else 4096), b"dt", ramdisk)
    return root, state, (media / "boot.img").read_bytes()


class Selection(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        images = self.work / "images"
        images.mkdir(mode=0o700)
        (images / "geometry.txt").write_bytes(ROWS)
        records = {}
        for role in LIMITS:
            data = (
                b"ANDROID!"
                + (role.encode() * 20000)[: (65536 if role == "boot" else 4096) - 8]
            )
            (images / f"{role}.img").write_bytes(data)
            records[role] = {"bytes": len(data), "sha256": sha(data).hex()}
        manifest = json.dumps(records, indent=2).encode()
        (images / "installed.json").write_bytes(manifest)
        self.stock = (images / "boot.img").read_bytes()
        old, original, first = pair(self.work / "A", False)
        root, spec, second = pair(self.work / "B", True)
        pins = frame_plan.Predecessor(
            sha(ROWS).hex(),
            sha(manifest).hex(),
            sha(original).hex(),
            sha(installation(first, ROWS, UUID, original)).hex(),
            sha(old.read_bytes()).hex(),
            LINKS,
            False,
        )
        expected = Expected(
            root.stat().st_size,
            sha(root.read_bytes()),
            bytes.fromhex(verity_digest(root)),
        )
        publication = frame_plan.prepare(
            root,
            frame_plan.Candidate(SOURCE, expected),
            images=images,
            media=old.parent,
            frame=old,
            pins=pins,
        )
        common = {
            "command": "prepare",
            "images": images,
            "capture_sha256": pins.installed,
            "geometry_sha256": pins.geometry,
            "original_receipt": pins.final,
            "original_mode": "canonical",
            "bundle": self.work,
            "init": self.work / "unused",
        }
        self.a = Namespace(
            **common,
            selection="original",
            media=old.parent,
            root=old,
            boot_sha256=sha(first).hex(),
            state_spec_sha256=pins.spec,
            installer=self.work / "back",
        )
        self.b = Namespace(
            **common,
            selection="delivered",
            media=root.parent,
            root=root,
            boot_sha256=sha(second).hex(),
            state_spec_sha256=sha(spec).hex(),
            installer=self.work / "out",
            original_media=old.parent,
            original_root=old,
            original_spec_sha256=pins.spec,
            original_root_sha256=pins.root,
            placement=[f"{d}:{n}" for d, n in LINKS],
            provenance_sha256=SOURCE.hex(),
            root_bytes=expected.size,
            root_sha256=expected.sha256.hex(),
            root_verity=expected.measurement.hex(),
            published_plan_sha256=sha(publication).hex(),
            confirmed_publication=True,
        )

    def references(self, a: Namespace, receipt: str) -> Namespace:
        return Namespace(
            images=a.images,
            media=a.media,
            frame=a.root,
            geometry_sha256=a.geometry_sha256,
            installed_sha256=a.capture_sha256,
            spec_sha256=a.state_spec_sha256,
            final_sha256=receipt,
            stock_suffix=True,
            cut=installer.BLOCK,
            paired_linux=True,
            root=self.work / "backup",
            manifest_sha256=sha(b"saved").hex(),
        )

    def test_delivery_and_paired_consumers(self) -> None:
        for a in (self.b, self.a):
            boot = (a.media / "boot.img").read_bytes()
            spec = (a.media / "state.spec").read_bytes()
            full = boot + self.stock[len(boot) :]
            raw = installation(full, ROWS, UUID, spec)
            self.assertTrue(raw.startswith(b"FRICOI02\x01"))
            a.installer.mkdir()
            with patch.object(installer, "package") as package:
                boot_update.run(a)
                package.assert_called_once_with(a.bundle, a.init, a.installer, raw)
            self.assertEqual((a.installer / "boot.payload").read_bytes(), full)
            ref = self.references(a, sha(raw).hex())
            geometry, pins, state = measure.paired_references(ref)
            self.assertEqual((geometry, state.encode()), (ROWS, spec))
            self.assertEqual(pins[8:40], sha(full))
            self.assertEqual(backup._references(ref)[:2], (ROWS, pins))
            self.assertEqual(measure.reference(ref)[1][:160], pins)
            context = restore_plan(
                a.images,
                a.capture_sha256,
                a.media,
                ref.final_sha256,
                root=a.root,
                state_spec_sha256=a.state_spec_sha256,
                stock_suffix=True,
            )
            self.assertTrue(context.startswith(b"FRICOR02"))
            self.assertTrue(
                context.endswith(
                    b"".join(pins[i + 8 : i + 40] for i in range(0, 160, 40)) + spec
                )
            )
            ref.stock_suffix = False
            with self.assertRaises(ValueError):
                measure.paired_references(ref)

    def test_return_context_and_sidecar(self) -> None:
        a = self.b
        _, raw = boot_update.delivery(a)
        saved = self.work / "saved"
        saved.mkdir()
        manifest = json.dumps({"sha256": sha(b"generated").hex()}).encode()
        (saved / "manifest.json").write_bytes(manifest)
        (saved / "geometry.txt").write_bytes(ROWS)
        source = saved / "userdata.img"
        with source.open("wb") as f:
            f.truncate(PREFIX)
        evidence = final_boot.Evidence(
            a.geometry_sha256,
            a.capture_sha256,
            sha(manifest).hex(),
            a.state_spec_sha256,
            sha(raw).hex(),
            bytes(range(6)),
            True,
        )
        ref = self.references(a, evidence.final)
        ref.manifest_sha256 = evidence.manifest
        _, plan, layout = measure.reference(ref)
        request = b"T" * 16 + plan
        report = (
            measure.HEADER.pack(
                b"MSR1", sha(request), sha(ROWS), evidence.links, preserve.CAPACITY
            )
            + sha(b"used")
            + layout
            + b"H" * 128
            + sha(GUARD)
            + sha(b"")
        )
        observation = self.work / "observation"
        observation.write_bytes(request + report)
        op = whole_return.Operation(
            evidence.geometry,
            evidence.installed,
            evidence.manifest,
            evidence.spec,
            evidence.final,
            sha(request + report).hex(),
            evidence.links,
            ref.cut,
            True,
        )
        # Exercise full recovery context validation without a device-sized backup.
        with (
            patch.object(final_boot.verify_backup, "verify"),
            patch.object(whole_return, "_regular", return_value=source.open("rb")),
            patch.object(installer, "plan", return_value=b"FRICOI01" + bytes(57)),
        ):
            whole = whole_return.prepare(
                a.images, saved, a.media, a.root, observation, op
            )
            result = final_boot.prepare(a.images, saved, a.media, a.root, evidence)
        self.assertTrue(result.operation.endswith(whole.context))
        self.assertEqual(result.boot, self.stock)
        (a.media / "measured-root.spec").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            result.unchanged()

    def test_mixed_records_and_missing_sidecar(self) -> None:
        a = self.b
        _, raw = boot_update.delivery(a)
        for field, value in (
            ("original_mode", "stock-suffix"),
            ("original_receipt", sha(raw).hex()),
            ("boot_sha256", self.a.boot_sha256),
            ("geometry_sha256", "0" * 64),
            ("root_bytes", 4096),
            ("root_sha256", a.root_verity),
            ("root_verity", a.root_sha256),
            ("published_plan_sha256", a.original_receipt),
            ("original_root", a.root),
            ("placement", list(reversed(a.placement))),
            ("selection", "original"),
            ("selection", None),
            ("published_plan_sha256", None),
            ("confirmed_publication", False),
        ):
            with (
                self.subTest(field=field),
                patch.object(a, field, value),
                self.assertRaises(ValueError),
            ):
                boot_update.run(a)
        for receipt in (a.original_receipt, a.published_plan_sha256):
            with self.assertRaises(ValueError):
                measure.paired_references(self.references(a, receipt))
        (a.media / "measured-root.spec").unlink()
        with self.assertRaises((ValueError, FileNotFoundError)):
            measure.paired_references(self.references(a, sha(raw).hex()))

    def test_guarded_layout_and_companions(self) -> None:
        a = self.b
        sidecar = a.media / "state.spec"
        good = sidecar.read_bytes()
        for identity, prefix in ((bytes(16), PREFIX), (UUID, PREFIX // 2)):
            changed = StateSpec(identity.hex(), a.root_verity, prefix).encode()
            sidecar.write_bytes(changed)
            with (
                patch.object(a, "state_spec_sha256", sha(changed).hex()),
                self.assertRaisesRegex(ValueError, "original guarded volume"),
            ):
                boot_update.delivery(a)
        sidecar.write_bytes(good)
        (a.images / "recovery.img").write_bytes(b"!" * 4096)
        with self.assertRaises(ValueError):
            boot_update.delivery(a)

    def test_original_full_receipt(self) -> None:
        a = self.a
        payload, raw = boot_update.delivery(a)
        a.original_mode = "stock-suffix"
        with self.assertRaises(ValueError):
            boot_update.delivery(a)
        a.original_receipt = sha(raw).hex()
        self.assertEqual(boot_update.delivery(a), (payload, raw))

    def test_feed_rechecks_retained_inputs(self) -> None:
        a = self.b
        full, raw = boot_update.delivery(a)
        a.command = "feed"
        a.installer.mkdir()
        files = {
            "boot.payload": full,
            "install.plan": raw,
            "install.key": b"K" * 32,
            "boot.img": b"fixture",
            "initramfs.gz": b"fixture",
        }
        for name, data in files.items():
            (a.installer / name).write_bytes(data)
        a.acm = str(a.installer / "boot.img")
        with (
            patch.object(
                boot_update, "embedded", side_effect=lambda _, name: files[name]
            ),
            patch.object(stat, "S_ISCHR", return_value=True),
            patch.object(installer, "_deliver") as send,
        ):
            boot_update.run(a)
            self.assertEqual(
                send.call_args.args[1:3], (a.installer / "boot.payload", raw)
            )
            check = send.call_args.kwargs["before_write"]
            check()
            a.original_root.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "inputs changed"):
                check()

    def test_drift_before_packaging(self) -> None:
        a = self.b
        original = boot_update.delivery

        def change(args: Namespace) -> tuple[bytes, bytes]:
            result = original(args)
            (args.media / "measured-root.spec").write_bytes(b"drift")
            return result

        with (
            patch.object(boot_update, "delivery", change),
            self.assertRaisesRegex(ValueError, "inputs changed"),
        ):
            boot_update.run(a)
