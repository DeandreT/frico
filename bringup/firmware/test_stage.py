# SPDX-License-Identifier: MIT
"""Offline end-to-end cases with invented FAT16, ext4 and OTA data."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from component_sets import ComponentSet
from containers import BLUETOOTH, METADATA, MODEM, ImageReference, Refused
import stage
import vendor as vendor_reader
from vendor import _decoded

HERE = Path(__file__).resolve().parent
BLOCK = 4096
ELF = b"\x7fELF synthetic Wi-Fi record"
SEGMENT = b"synthetic DSP load segment"
ACDB_HEADER = b"QCMSNDDB" + b"\0" * 8
METADATA_BODY = (
    b"ota-type=BLOCK\npre-device=PICOA8110\n"
    b"post-build=synthetic/Phoenix_ovs/PICOA8110:10/demo/5.13.8-release:user/test-keys\n"
)


def mdt(*, unsplit=False):
    header = bytearray(84)
    header[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<I", header, 28, 52)
    struct.pack_into("<HH", header, 42, 32, 1)
    struct.pack_into("<8I", header, 52, 1, 84 if unsplit else 4096, 0, 0,
                     len(SEGMENT), len(SEGMENT), 0, 0)
    return bytes(header) + (SEGMENT if unsplit else b"")


def fat16(tree):
    """Synthetic short FAT16 with 8.3 names and nontrivial regular-file chains."""
    sector, fat_sectors, root_entries, total_sectors = 512, 32, 32, 8192
    root = (1 + fat_sectors) * sector
    data = root + root_entries * 32
    image = bytearray(data)
    image[:3] = b"\xeb\x3c\x90"
    image[3:11] = b"FRICOFAT"
    image[510:512] = b"\x55\xaa"
    struct.pack_into("<HBHBHHBHHHII", image, 11, sector, 1, 1, 1, root_entries,
                     total_sectors, 0xf8, fat_sectors, 32, 64, 0, 0)
    struct.pack_into("<2H", image, sector, 0xfff8, 0xffff)
    next_cluster = 2

    def allocate(size):
        nonlocal next_cluster
        count = max(1, (size + sector - 1) // sector)
        first = next_cluster
        next_cluster += count
        for cluster in range(first, next_cluster):
            end = 0xffff if cluster + 1 == next_cluster else cluster + 1
            struct.pack_into("<H", image, sector + cluster * 2, end)
        image.extend(b"\0" * (count * sector))
        return first, data + (first - 2) * sector

    def directory(entries, offset):
        assert len(entries) < 16
        for i, (name, value) in enumerate(entries.items()):
            label, _, suffix = name.upper().partition(".")
            record = offset + i * 32
            image[record:record + 11] = (label.ljust(8) + suffix.ljust(3)).encode("ascii")
            nested = isinstance(value, dict)
            size = 0 if nested else len(value)
            first, position = allocate(size)
            image[record + 11] = 16 if nested else 32
            struct.pack_into("<HI", image, record + 26, first, size)
            if nested:
                directory(value, position)
            else:
                image[position:position + size] = value

    directory(tree, root)
    return bytes(image)


def vendor_image(root):
    fd = os.memfd_create("frico-synthetic-ext4")
    with os.fdopen(fd, "r+b") as file:
        file.truncate(8 * 1024**2)
        command = ["/usr/bin/mkfs.ext4", "-q", "-F", "-b", "4096", "-d", str(root),
                   f"/proc/self/fd/{fd}"]
        subprocess.run(command, pass_fds=(fd,), check=True, capture_output=True)
        return file.read()


def compressed(data):
    return subprocess.run(["/usr/bin/brotli", "-q", "1", "-c"], input=data, capture_output=True,
                          check=True).stdout


class StageTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="frico-firmware-test-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.output = self.root / "new-output"

    def fixture(self, *, delta=False, duplicate=False, missing_split=False, symlink=False,
                bad_crc=False, reference=False, gap=False, metadata=METADATA_BODY):
        vendor = self.root / "vendor"
        files = {
            "firmware/a650_zap.mdt": mdt(unsplit=True),
            "firmware/a650_sqe.fw": b"dummy SQE",
            "firmware/a650_gmu.bin": b"dummy GMU",
            "etc/sensors/sns_reg_config": b"synthetic sensor config",
            "etc/sensors/config/synthetic.json": b'{"test":true}',
            "etc/sensors/config/ignored.bin": b"ignored",
            "etc/acdbdata/adsp_avs_config.acdb": b"synthetic AVS config",
            "etc/acdbdata/wsa8810/base/MTP/global.acdb": ACDB_HEADER + b"GCDB" + b"\0" * 12,
            "etc/acdbdata/wsa8810/base/MTP/device.acdb": ACDB_HEADER + b"AVDB" + b"\0" * 12,
            "lib/rfsa/adsp/libcapi_synthetic.so": b"synthetic CAPI",
            "lib/rfsa/adsp/sami_audio_config.json": b'{"test":true}',
            "lib/rfsa/adsp/unrelated.so": b"ignored",
        }
        for relative, payload in files.items():
            path = vendor / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        if symlink:
            path = vendor / "firmware/a650_sqe.fw"
            path.unlink()
            path.symlink_to("/untrusted/firmware")
        image = vendor_image(vendor)
        total = len(image) // BLOCK
        split = total // 2
        pack = self.root / "input.zip"
        modem = {}
        for dsp in ("adsp", "slpi", "cdsp"):
            modem[f"{dsp}.mdt"] = mdt()
            if not (dsp == "slpi" and missing_split):
                modem[f"{dsp}.b00"] = SEGMENT
        modem["qca6390"] = {"amss20.bin": ELF * 60, "m3.bin": ELF, "bdwlanq.elf": ELF}
        modem_image = fat16({"image": modem})
        bt_image = fat16({"image": {"htbtfw20.tlv": b"bt", "htnv20.bin": b"nv"}})
        zero_start = total + int(gap)
        with zipfile.ZipFile(pack, "w", zipfile.ZIP_STORED) as zip_file:
            zip_file.writestr(METADATA, metadata)
            zip_file.writestr(MODEM, modem_image, compress_type=zipfile.ZIP_DEFLATED)
            zip_file.writestr(BLUETOOTH, bt_image)
            first_op = "move" if delta else "new"
            zip_file.writestr("vendor.transfer.list",
                              f"4\n{total + 1}\n0\n0\n{first_op} 2,{split},{total}\n"
                              f"new 2,0,{split}\nzero 2,{zero_start},{zero_start + 1}\n")
            zip_file.writestr("vendor.patch.dat", b"")
            zip_file.writestr("vendor.new.dat.br", compressed(image[split * BLOCK:] + image[:split * BLOCK]))
            zip_file.writestr("unrelated.bin", b"synthetic unused content")
            if duplicate:
                zip_file.writestr("VENDOR.PATCH.DAT", b"")
        if bad_crc:
            with zipfile.ZipFile(pack) as zip_file:
                entry_offset = zip_file.getinfo("unrelated.bin").header_offset
            with pack.open("r+b") as file:
                file.seek(entry_offset + 30 + len("unrelated.bin"))
                file.write(b"!")
        if reference:
            images = (modem_image, bt_image, image + b"\0" * (BLOCK * (1 + int(gap))))
            refs = [ImageReference(len(data), hashlib.sha256(data).hexdigest()) for data in images]
            return pack, ComponentSet(pack.stat().st_size, *refs)
        return pack

    def cli(self, pack, mode="stage", *, expected=None, bluetooth=False, output=None):
        if expected is None:
            expected = hashlib.sha256(pack.read_bytes()).hexdigest()
        args = [sys.executable, "-B", str(HERE / "stage.py"), mode, "--ota", str(pack),
                "--expected-sha256", expected, "--expected-target", "phoenix_ovs",
                "--expected-version", "5.13.8"]
        if mode == "stage":
            args.extend(("--output", str(output or self.output)))
        if bluetooth:
            args.append("--bluetooth")
        return subprocess.run(args, cwd="/", capture_output=True, text=True, timeout=30)

    def _component_args(self, pack, mode="stage"):
        args = [mode, "--ota", str(pack), "--expected-component-set", "b10113",
                "--expected-target", "phoenix_ovs", "--expected-version", "5.13.8"]
        if mode == "stage":
            args.extend(("--output", str(self.output)))
        return args

    def _component_cli(self, args, reference):
        with (patch.dict(stage.COMPONENT_SETS, {"b10113": reference}),
              redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err):
            code = stage.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_inventory_and_stage_from_nested_ota(self):
        pack = self.fixture()
        inventory = self.cli(pack, "inventory")
        self.assertEqual(inventory.returncode, 0, inventory.stderr)
        self.assertFalse(self.output.exists())
        self.assertNotIn("bluetooth-qca6390", json.loads(inventory.stdout)["files_by_subsystem"])

        staged = self.cli(pack, bluetooth=True)
        self.assertEqual(staged.returncode, 0, staged.stderr)
        summary = json.loads(staged.stdout)
        self.assertNotIn("verification", summary)
        self.assertEqual(json.loads((self.output / "firmware-manifest.json").read_bytes()), summary)
        self.assertNotIn(str(self.root), staged.stdout)
        self.assertIn("bluetooth-qca6390", summary["files_by_subsystem"])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        for path in self.output.rglob("*"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)
            self.assertFalse(path.is_symlink())
        fw = self.output / stage.FW
        self.assertEqual((fw / "slpi.b00").read_bytes(), SEGMENT)
        self.assertEqual((self.output / stage.WIFI / "board.bin").read_bytes(), ELF)
        self.assertFalse((self.output / stage.WIFI / "board-2.bin").exists())
        self.assertEqual((self.output / stage.SENSORS / "sns_reg.conf").read_bytes(),
                         b"synthetic sensor config")
        self.assertFalse(any(p.name in {"ignored.bin", "unrelated.so", "unrelated.bin"}
                             for p in self.output.rglob("*")))
        refused = self.cli(pack, output=self.output)
        self.assertNotEqual(refused.returncode, 0)
        self.assertTrue((fw / "slpi.b00").is_file())

    def test_component_inventory_and_stage_keep_manifest_contract(self):
        pack, reference = self.fixture(reference=True)
        with patch.object(stage, "verify_digest", side_effect=AssertionError("unexpected whole ZIP hash")):
            code, out, err = self._component_cli(self._component_args(pack, "inventory"), reference)
            self.assertEqual(code, 0, err)
            inventory = json.loads(out)
            self.assertEqual(inventory["verification"], {
                "scope": "firmware_component_sha256",
                "component_set": "b10113",
                "whole_zip_sha256_verified": False,
            })
            self.assertNotIn("bluetooth-qca6390", inventory["files_by_subsystem"])
            self.assertFalse(self.output.exists())

            code, out, err = self._component_cli(self._component_args(pack) + ["--bluetooth"], reference)
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary.pop("verification"), inventory["verification"])
            self.assertEqual(json.loads((self.output / "firmware-manifest.json").read_bytes()), summary)
            self.assertIn("bluetooth-qca6390", summary["files_by_subsystem"])

    def test_each_component_mismatch_stops_before_filesystem_reads_or_publish(self):
        pack, reference = self.fixture(reference=True)
        for field, label in (("modem", "Modem"), ("bluetooth", "Bluetooth"), ("vendor", "Raw vendor")):
            altered = replace(getattr(reference, field), sha256="0" * 64)
            with (self.subTest(field=field), patch.object(stage, "Fat16") as fat,
                  patch.object(vendor_reader, "_ext4_extent") as ext4, patch.object(stage, "publish") as publish):
                # Bluetooth is not selected for output, but still has to match.
                code, out, err = self._component_cli(self._component_args(pack),
                                                     replace(reference, **{field: altered}))
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertIn(f"{label} size or SHA-256 did not match", err)
                fat.assert_not_called()
                ext4.assert_not_called()
                publish.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_component_wrong_length_and_verification_argument_gates(self):
        pack, reference = self.fixture(reference=True)
        args = self._component_args(pack)
        with patch.object(stage, "zip_entry_count") as envelope:
            code, _, err = self._component_cli(args, replace(reference, archive_size=reference.archive_size + 1))
            self.assertEqual(code, 1)
            self.assertIn("ZIP length did not match", err)
            envelope.assert_not_called()
        for invalid in (args[:3] + args[5:], args + ["--expected-sha256", "0" * 64]):
            with redirect_stderr(io.StringIO()), patch.object(stage, "open_ota") as opened:
                with self.assertRaises(SystemExit) as error:
                    stage.main(invalid)
                self.assertEqual(error.exception.code, 2)
                opened.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_component_mode_refuses_implicit_vendor_zeroes(self):
        pack, reference = self.fixture(reference=True, gap=True)
        with patch.object(vendor_reader, "_ext4_extent") as ext4:
            code, _, err = self._component_cli(self._component_args(pack), reference)
            self.assertEqual(code, 1)
            self.assertIn("complete vendor coverage", err)
            ext4.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_component_mode_keeps_identity_and_unused_zip_crc_checks(self):
        for fixture_args, message in (
            ({"metadata": METADATA_BODY.replace(b"5.13.8", b"5.13.7")}, "OTA identity"),
            ({"bad_crc": True}, "invalid input"),
        ):
            with self.subTest(fixture_args=fixture_args):
                pack, reference = self.fixture(reference=True, **fixture_args)
                with patch.object(stage, "_collect_component_set") as collect:
                    code, _, err = self._component_cli(self._component_args(pack), reference)
                    self.assertEqual(code, 1)
                    self.assertIn(message, err)
                    collect.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_delta_conflict_missing_split_symlink_and_unused_bad_crc(self):
        for option in ("delta", "duplicate", "missing_split", "symlink", "bad_crc"):
            with self.subTest(option=option), tempfile.TemporaryDirectory(dir=self.root) as scratch:
                previous = self.root
                self.root = Path(scratch)
                try:
                    pack = self.fixture(**{option: True})
                    process = self.cli(pack)
                    self.assertNotEqual(process.returncode, 0)
                    self.assertFalse(self.output.exists())
                    self.assertNotIn(str(pack), process.stderr)
                finally:
                    self.root = previous

    def test_digest_and_input_path_gates(self):
        pack = self.fixture()
        bad = self.cli(pack, expected="0" * 64)
        self.assertIn("SHA-256 did not match", bad.stderr)
        self.assertNotIn("0" * 64, bad.stderr)
        symlink = self.root / "link.zip"
        symlink.symlink_to(pack)
        self.assertNotEqual(self.cli(symlink).returncode, 0)
        self.assertFalse(self.output.exists())

    def test_rejects_an_oversized_central_directory_before_open(self):
        pack = self.fixture()
        with pack.open("r+b") as source:
            source.seek(-22 + 12, os.SEEK_END)
            source.write(struct.pack("<I", 2 * 1024**2))
        process = self.cli(pack)
        self.assertIn("Unsupported ZIP envelope or central directory", process.stderr)
        self.assertFalse(self.output.exists())

    def test_publish_cleans_up_its_own_incomplete_tree(self):
        saved = stage.Payloads()
        relative = "usr/lib/firmware/dummy.bin"
        saved.add("test", relative, b"invented")
        sibling = self.root / "unrelated"
        sibling.write_bytes(b"preserve")
        put = stage._put

        def fail_on_manifest(root, path, data):
            if path == "firmware-manifest.json":
                self.assertEqual((self.output / relative).read_bytes(), b"invented")
                raise OSError("synthetic manifest write failure")
            put(root, path, data)

        with patch.object(stage, "_put", side_effect=fail_on_manifest):
            with self.assertRaises(OSError):
                stage.publish(str(self.output), saved)
        self.assertFalse(self.output.exists())
        self.assertEqual(sibling.read_bytes(), b"preserve")

    def test_runtime_guard_runs_before_opening_user_inputs(self):
        for guard, message in (
            (patch.object(stage.sys, "version_info", (3, 10, 0)), "Python 3.11 or newer"),
            (patch.object(stage.shutil.rmtree, "avoids_symlink_attacks", False),
             "descriptor-anchored cleanup is unavailable"),
        ):
            with self.subTest(message=message), guard, redirect_stderr(io.StringIO()) as stderr:
                with patch.object(stage.QuietParser, "parse_args") as parse_args:
                    self.assertEqual(stage.main([]), 1)
                    parse_args.assert_not_called()
                self.assertIn(message, stderr.getvalue())
        self.assertFalse(self.output.exists())

    def test_brotli_stream_boundaries(self):
        data = b"A" * (20 * 1024**2)
        encoded = compressed(data)
        stream = _decoded(io.BytesIO(encoded))
        sizes = [len(chunk) for chunk in stream]
        self.assertEqual(sum(sizes), len(data))
        self.assertLessEqual(max(sizes), 1024**2)
        for broken in (encoded[:-1], encoded + b"trailing"):
            with self.assertRaises(Refused):
                list(_decoded(io.BytesIO(broken)))


if __name__ == "__main__":
    unittest.main()
