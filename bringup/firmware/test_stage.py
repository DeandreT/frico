# SPDX-License-Identifier: MIT
"""Synthetic OTA builders shared by the firmware and unchanged consumer tests."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from typing import TypeAlias
import unittest
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))

from frico import _firmware_image
from frico._engine import (
    EngineResult,
    EngineSpec,
    EngineUnavailable,
    VerifyArchiveAt,
    run_engine,
)

BLUETOOTH = "firmware-update/BTFM.bin"
METADATA = "META-INF/com/android/metadata"
MODEM = "firmware-update/NON-HLOS.bin"
BLOCK = 4096
ELF = b"\x7fELF synthetic Wi-Fi record"
SEGMENT = b"synthetic DSP load segment"
ACDB_HEADER = b"QCMSNDDB" + b"\0" * 8
METADATA_BODY = (
    b"ota-type=BLOCK\npre-device=PICOA8110\n"
    b"post-build=synthetic/Phoenix_ovs/PICOA8110:10/demo/5.13.8-release:user/test-keys\n"
)
FatTree: TypeAlias = dict[str, "bytes | FatTree"]
_FW = "usr/lib/firmware"
_WIFI = f"{_FW}/ath11k/QCA6390/hw2.0"
_ZAP = f"{_FW}/qcom/sm8250/pico/phoenix"
_AUDIO = "usr/share/qcom/pico4-audio"
_SENSORS = "usr/share/qcom/pico4/sensors"
_EXTERNAL = [
    "per-unit SLPI registry and registry version",
    "per-unit camera, IMU, and lens calibration",
    "runtime P4AC audio export and optional per-unit audio profile",
]
_COUNTS = {
    "adreno650": 3,
    "audio": 5,
    "dsp-adsp": 2,
    "dsp-cdsp": 2,
    "dsp-slpi": 2,
    "sensors": 2,
    "wifi-qca6390": 3,
}


def mdt(*, unsplit: bool = False) -> bytes:
    header = bytearray(84)
    header[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<I", header, 28, 52)
    struct.pack_into("<HH", header, 42, 32, 1)
    struct.pack_into(
        "<8I",
        header,
        52,
        1,
        84 if unsplit else 4096,
        0,
        0,
        len(SEGMENT),
        len(SEGMENT),
        0,
        0,
    )
    return bytes(header) + (SEGMENT if unsplit else b"")


def fat16(tree: FatTree) -> bytes:
    sector, fat_sectors, root_entries = 512, 32, 32
    root = (1 + fat_sectors) * sector
    data = root + root_entries * 32
    image = bytearray(data)
    image[510:512] = b"\x55\xaa"
    struct.pack_into(
        "<HBHBHHBH", image, 11, sector, 1, 1, 1, root_entries, 8192, 0xF8, fat_sectors
    )
    struct.pack_into("<2H", image, sector, 0xFFF8, 0xFFFF)
    next_cluster = 2

    def directory(entries: FatTree, offset: int) -> None:
        nonlocal next_cluster
        assert len(entries) < 16
        for index, (name, value) in enumerate(entries.items()):
            leaf, _, suffix = name.upper().partition(".")
            record = offset + index * 32
            size = len(value) if isinstance(value, bytes) else 0
            clusters = max(1, (size + sector - 1) // sector)
            first = next_cluster
            next_cluster += clusters
            for current in range(first, next_cluster):
                following = 0xFFFF if current + 1 == next_cluster else current + 1
                struct.pack_into("<H", image, sector + current * 2, following)
            image.extend(b"\0" * (clusters * sector))
            image[record : record + 11] = (leaf.ljust(8) + suffix.ljust(3)).encode(
                "ascii"
            )
            image[record + 11] = 32 if isinstance(value, bytes) else 16
            struct.pack_into("<HI", image, record + 26, first, size)
            position = data + (first - 2) * sector
            if isinstance(value, bytes):
                image[position : position + size] = value
            else:
                directory(value, position)

    directory(tree, root)
    return bytes(image)


def vendor_image(root: Path) -> bytes:
    fd = os.memfd_create("frico-synthetic-ext4")
    with os.fdopen(fd, "r+b") as stream:
        stream.truncate(8 * 1024**2)
        subprocess.run(
            [
                "/usr/bin/mkfs.ext4",
                "-q",
                "-F",
                "-b",
                "4096",
                "-d",
                str(root),
                f"/proc/self/fd/{fd}",
            ],
            pass_fds=(fd,),
            check=True,
            capture_output=True,
        )
        return stream.read()


def compressed(data: bytes) -> bytes:
    return subprocess.run(
        ["/usr/bin/brotli", "-q", "1", "-c"],
        input=data,
        capture_output=True,
        check=True,
    ).stdout


def expected_files(bluetooth: bool) -> dict[str, bytes]:
    files = {
        f"{_ZAP}/a650_zap.mdt": mdt(unsplit=True),
        f"{_FW}/qcom/a650_sqe.fw": b"dummy SQE",
        f"{_FW}/qcom/a650_gmu.bin": b"dummy GMU",
        f"{_SENSORS}/sns_reg.conf": b"synthetic sensor config",
        f"{_SENSORS}/config/synthetic.json": b'{"test":true}',
        f"{_AUDIO}/acdb/adsp_avs_config.acdb": b"synthetic AVS config",
        f"{_AUDIO}/dsp/adsp/libcapi_synthetic.so": b"synthetic CAPI",
        f"{_AUDIO}/dsp/adsp/sami_audio_config.json": b'{"test":true}',
        "usr/lib/pico4-audio/acdb/global.acdb": b"QCMSNDDB"
        + b"\0" * 8
        + b"GCDB"
        + b"\0" * 12,
        "usr/lib/pico4-audio/acdb/device.acdb": b"QCMSNDDB"
        + b"\0" * 8
        + b"AVDB"
        + b"\0" * 12,
        f"{_WIFI}/amss.bin": b"\x7fELF synthetic Wi-Fi record" * 60,
        f"{_WIFI}/m3.bin": b"\x7fELF synthetic Wi-Fi record",
        f"{_WIFI}/board.bin": b"\x7fELF synthetic Wi-Fi record",
    }
    for name in ("adsp", "cdsp", "slpi"):
        files[f"{_FW}/{name}.mdt"] = mdt()
        files[f"{_FW}/{name}.b00"] = b"synthetic DSP load segment"
    if bluetooth:
        files[f"{_FW}/qca/htbtfw20.tlv"] = b"bt"
        files[f"{_FW}/qca/htnv20.bin"] = b"nv"
    return files


def expected_summary(mode: str, bluetooth: bool) -> dict[str, object]:
    counts = dict(_COUNTS)
    if bluetooth:
        counts["bluetooth-qca6390"] = 2
    return {
        "schema": "frico.private_firmware.v1",
        "mode": mode,
        "target": "phoenix_ovs",
        "version": "5.13.8",
        "files_by_subsystem": dict(sorted(counts.items())),
        "external_inputs": _EXTERNAL,
    }


def _invoke(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(HERE / "stage.py"), *args],
        cwd="/",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def component_fixture(root: Path) -> dict[str, tuple[int, str]]:
    """Return independent synthetic reference facts for the Rust unit test."""
    case = StageFixtureCase()
    case.root = root
    pins: dict[str, tuple[int, str]] = {}
    build_image = vendor_image

    def image_with_pin(source: Path) -> bytes:
        image = build_image(source)
        size = len(image) + BLOCK
        pins["vendor"] = (size, hashlib.sha256(image + bytes(BLOCK)).hexdigest())
        return image

    with patch(f"{__name__}.vendor_image", new=image_with_pin):
        path = case.fixture()
    with zipfile.ZipFile(path) as ota:
        for name, member in (("modem", MODEM), ("bt", BLUETOOTH)):
            data = ota.read(member)
            pins[name] = (len(data), hashlib.sha256(data).hexdigest())
    return pins


class StageFixtureCase(unittest.TestCase):
    """Shared synthetic OTA fixture setup and CLI runner without test methods."""

    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory(prefix="frico-firmware-test-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.output = self.root / "new-output"

    def fixture(
        self,
        *,
        delta: bool = False,
        duplicate: bool = False,
        missing_split: bool = False,
        symlink: bool = False,
        bad_crc: bool = False,
        bad_brotli: bool = False,
        bad_identity: bool = False,
    ) -> Path:
        source = self.root / "vendor"
        files = {
            "firmware/a650_zap.mdt": mdt(unsplit=True),
            "firmware/a650_sqe.fw": b"dummy SQE",
            "firmware/a650_gmu.bin": b"dummy GMU",
            "etc/sensors/sns_reg_config": b"synthetic sensor config",
            "etc/sensors/config/synthetic.json": b'{"test":true}',
            "etc/sensors/config/ignored.bin": b"ignored",
            "etc/acdbdata/adsp_avs_config.acdb": b"synthetic AVS config",
            "etc/acdbdata/wsa8810/base/MTP/global.acdb": ACDB_HEADER
            + b"GCDB"
            + b"\0" * 12,
            "etc/acdbdata/wsa8810/base/MTP/device.acdb": ACDB_HEADER
            + b"AVDB"
            + b"\0" * 12,
            "lib/rfsa/adsp/libcapi_synthetic.so": b"synthetic CAPI",
            "lib/rfsa/adsp/sami_audio_config.json": b'{"test":true}',
            "lib/rfsa/adsp/unrelated.so": b"ignored",
        }
        for relative, payload in files.items():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        if symlink:
            target = source / "firmware/a650_sqe.fw"
            target.unlink()
            target.symlink_to("/synthetic/not-readable")
        image = vendor_image(source)
        blocks = len(image) // BLOCK
        halfway = blocks // 2
        modem: FatTree = {
            "qca6390": {"amss20.bin": ELF * 60, "m3.bin": ELF, "bdwlanq.elf": ELF}
        }
        for name in ("adsp", "slpi", "cdsp"):
            modem[f"{name}.mdt"] = mdt()
            if not (name == "slpi" and missing_split):
                modem[f"{name}.b00"] = SEGMENT
        pack = self.root / "input.zip"
        with zipfile.ZipFile(pack, "w") as ota:
            ota.writestr(
                METADATA,
                METADATA_BODY.replace(b"5.13.8", b"5.13.7")
                if bad_identity
                else METADATA_BODY,
            )
            ota.writestr(
                MODEM, fat16({"image": modem}), compress_type=zipfile.ZIP_DEFLATED
            )
            ota.writestr(
                BLUETOOTH,
                fat16({"image": {"htbtfw20.tlv": b"bt", "htnv20.bin": b"nv"}}),
            )
            opcode = "move" if delta else "new"
            ota.writestr(
                "vendor.transfer.list",
                f"4\n{blocks + 1}\n0\n0\n{opcode} 2,{halfway},{blocks}\n"
                f"new 2,0,{halfway}\nzero 2,{blocks},{blocks + 1}\n",
            )
            ota.writestr("vendor.patch.dat", b"")
            vendor_stream = compressed(
                image[halfway * BLOCK :] + image[: halfway * BLOCK]
            )
            ota.writestr(
                "vendor.new.dat.br", vendor_stream[:-1] if bad_brotli else vendor_stream
            )
            ota.writestr("unrelated.bin", b"invented separate payload")
            if duplicate:
                ota.writestr("VENDOR.PATCH.DAT", b"")
        if bad_crc:
            with zipfile.ZipFile(pack) as ota:
                start = ota.getinfo("unrelated.bin").header_offset
            with pack.open("r+b") as stream:
                stream.seek(start + 30 + len("unrelated.bin"))
                stream.write(b"!")
        return pack

    def cli(
        self,
        pack: Path,
        mode: str = "stage",
        *,
        expected: str | None = None,
        bluetooth: bool = False,
        output: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        pin = (
            hashlib.sha256(pack.read_bytes()).hexdigest()
            if expected is None
            else expected
        )
        args = [
            mode,
            "--ota",
            str(pack),
            "--expected-sha256",
            pin,
            "--expected-target",
            "phoenix_ovs",
            "--expected-version",
            "5.13.8",
        ]
        if mode == "stage":
            args.extend(("--output", str(output or self.output)))
        if bluetooth:
            args.append("--bluetooth")
        return _invoke(args)


class CompareTests(StageFixtureCase):
    def setUp(self) -> None:
        super().setUp()
        pack = self.fixture()
        self.pin = hashlib.sha256(pack.read_bytes()).hexdigest()
        self.common = [
            "--ota",
            str(pack),
            "--expected-target",
            "phoenix_ovs",
            "--expected-version",
            "5.13.8",
        ]
        self.options = ["--expected-sha256", self.pin]
        self.existing = ["--firmware-stage", str(self.output)]
        result = self.cli(pack, expected=self.pin)
        self.assertEqual(result.returncode, 0, result.stderr)

    def _snapshot(self) -> dict[Path, tuple[int, ...]]:
        # Parent and directory timestamps also detect temporary creation/removal.
        entries = {}
        for path in (self.root, *self.root.rglob("*")):
            st = path.lstat()
            entries[path] = (
                st.st_dev,
                st.st_ino,
                st.st_mode,
                st.st_uid,
                st.st_nlink,
                st.st_size,
                st.st_mtime_ns,
                st.st_ctime_ns,
            )
        return entries

    def _check(
        self, options: list[str], *, matches: bool = False, bluetooth: bool = False
    ) -> None:
        before = self._snapshot()
        result = _invoke(["compare", *self.common, *options])
        self.assertEqual(self._snapshot(), before)
        if matches:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(
                result.stdout,
                json.dumps(expected_summary("compare", bluetooth), sort_keys=True)
                + "\n",
            )
        else:
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "Firmware comparison refused\n")

    def test_exact_stage_bluetooth_and_verification_selection(self) -> None:
        args = self.options + self.existing
        leaf = self.output / _WIFI / "board.bin"
        os.utime(leaf, ns=(0, leaf.stat().st_mtime_ns))
        self._check(args, matches=True)
        self._check(args + ["--bluetooth"])
        self.assertEqual(leaf.stat().st_atime_ns, 0)
        other = self.root / "with-bluetooth"
        pack = self.root / "input.zip"
        self.assertEqual(self.cli(pack, bluetooth=True, output=other).returncode, 0)
        with_bt = self.options + ["--firmware-stage", str(other)]
        self._check(with_bt)
        self._check(with_bt + ["--bluetooth"], matches=True, bluetooth=True)
        self._check(["--expected-sha256", "0" * 64, *self.existing])
        for variant in ("b10102", "b10113"):
            self._check(["--expected-component-set", variant, *self.existing])

    def test_compare_options_never_select_publication(self) -> None:
        self._check(self.options)
        self._check(self.options + ["--firmware-stage", str(self.root / "absent")])
        self._check(self.options + self.existing + ["--output", str(self.root / "new")])
        before = self._snapshot()
        for mode in ("stage", "inventory"):
            reply = _invoke([mode, *self.common, *self.options, *self.existing])
            self.assertEqual(reply.returncode, 1)
            self.assertEqual(reply.stdout, "")
            self.assertNotIn(str(self.root), reply.stderr)
        for pins in ([], self.options + ["--expected-component-set", "b10113"]):
            reply = _invoke(["compare", *self.common, *pins, *self.existing])
            self.assertEqual(reply.returncode, 2)
            self.assertEqual(reply.stdout, "")
            self.assertNotIn(self.pin, reply.stderr)
            self.assertNotIn(str(self.root), reply.stderr)
        self.assertEqual(self._snapshot(), before)

    def test_same_length_private_edits_and_truncation(self) -> None:
        for name in (
            f"{_FW}/qcom/a650_gmu.bin",
            f"{_WIFI}/amss.bin",
            f"{_FW}/slpi.b00",
            "firmware-manifest.json",
        ):
            with self.subTest(name=name):
                path = self.output / name
                original = path.read_bytes()
                # Even semantically equivalent manifest whitespace must match.
                path.write_bytes(original[:-1] + b" ")
                self._check(self.options + self.existing)
                path.write_bytes(original)
        short = self.output / _WIFI / "m3.bin"
        short.write_bytes(short.read_bytes()[:-1])
        self._check(self.options + self.existing)

    def test_private_modes_names_links_and_file_types(self) -> None:
        args = self.options + self.existing
        leaf = self.output / _WIFI / "board.bin"
        for path in (self.output, leaf.parent, leaf):
            mode = stat.S_IMODE(path.stat().st_mode)
            path.chmod(mode | 0o040)
            self._check(args)
            path.chmod(mode)
        extra = leaf.parent / "unexpected-private-name"
        extra.mkdir()
        self._check(args)
        extra.rmdir()
        extra.write_bytes(b"extra")
        self._check(args)
        extra.unlink()
        outside = self.root / "outside"
        os.link(leaf, outside)
        self._check(args)
        outside.unlink()
        for path in (leaf, leaf.parent, self.output):
            path.rename(outside)
            path.symlink_to(outside)
            self._check(args)
            path.unlink()
            outside.rename(path)
        renamed = leaf.with_name("BOARD.bin")
        leaf.rename(renamed)
        self._check(args)
        renamed.unlink()
        self._check(args)
        os.mkfifo(leaf, 0o600)
        self._check(args)


class StageTests(StageFixtureCase):
    def test_complete_inventory_and_private_tree_match_fixed_bytes(self) -> None:
        pack = self.fixture()
        for enabled in (False, True):
            with self.subTest(bluetooth=enabled):
                inventory = self.cli(pack, "inventory", bluetooth=enabled)
                self.assertEqual(inventory.returncode, 0, inventory.stderr)
                self.assertEqual(
                    inventory.stdout,
                    json.dumps(expected_summary("inventory", enabled), sort_keys=True)
                    + "\n",
                )
                self.assertFalse(self.output.exists())
                output = self.root / f"private-stage-{enabled}"
                result = self.cli(pack, bluetooth=enabled, output=output)
                self.assertEqual(result.returncode, 0, result.stderr)
                report = expected_summary("stage", enabled)
                self.assertEqual(
                    result.stdout, json.dumps(report, sort_keys=True) + "\n"
                )
                expected = expected_files(enabled)
                expected["firmware-manifest.json"] = (
                    json.dumps(report, indent=2) + "\n"
                ).encode("ascii")
                directories = {
                    parent.as_posix()
                    for leaf in expected
                    for parent in Path(leaf).parents
                }
                actual: dict[str, bytes] = {}
                actual_dirs: set[str] = set()
                for path in (output, *output.rglob("*")):
                    attrs = path.lstat()
                    self.assertEqual(attrs.st_uid, os.geteuid())
                    name = path.relative_to(output).as_posix()
                    if stat.S_ISDIR(attrs.st_mode):
                        self.assertEqual(stat.S_IMODE(attrs.st_mode), 0o700)
                        actual_dirs.add(name)
                    else:
                        self.assertTrue(stat.S_ISREG(attrs.st_mode))
                        self.assertEqual(stat.S_IMODE(attrs.st_mode), 0o600)
                        self.assertEqual(attrs.st_nlink, 1)
                        actual[name] = path.read_bytes()
                self.assertEqual(actual, expected)
                self.assertEqual(actual_dirs, directories)
                refused = self.cli(pack, bluetooth=enabled, output=output)
                self.assertEqual(refused.returncode, 1)
                self.assertEqual((output / f"{_FW}/slpi.b00").read_bytes(), SEGMENT)

    def _refused(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertFalse(self.output.exists())
        self.assertNotIn(str(self.root), result.stderr)
        self.assertEqual(list(self.output.parent.glob(".firmware-image-*")), [])

    def test_invalid_archive_and_selected_firmware_never_publish(self) -> None:
        for name in (
            "delta",
            "duplicate",
            "missing_split",
            "symlink",
            "bad_crc",
            "bad_brotli",
            "bad_identity",
        ):
            with (
                self.subTest(name=name),
                tempfile.TemporaryDirectory(dir=self.root) as source,
            ):
                parent = self.root
                self.root = Path(source)
                try:
                    self._refused(self.cli(self.fixture(**{name: True})))
                finally:
                    self.root = parent

    def test_whole_zip_pin_and_linux_input_gates(self) -> None:
        pack = self.fixture()
        for bad in ("0" * 64, "0" * 32):
            self._refused(self.cli(pack, expected=bad))
        expected = hashlib.sha256(pack.read_bytes()).hexdigest()
        link = self.root / "linked.zip"
        link.symlink_to(pack)
        fifo = self.root / "fifo.zip"
        os.mkfifo(fifo, 0o600)
        for blocked in (link, fifo):
            self._refused(self.cli(blocked, expected=expected))
        truncated = self.root / "truncated.zip"
        truncated.write_bytes(pack.read_bytes()[:-12])
        self._refused(self.cli(truncated))
        with pack.open("r+b") as stream:
            stream.seek(-10, os.SEEK_END)
            stream.write(struct.pack("<I", 2 * 1024 * 1024))
        self._refused(self.cli(pack))

    def test_pairing_refuses_missing_executable_before_opening_an_ota(self) -> None:
        with patch.dict(
            os.environ,
            {"FRICO_FIRMWARE_IMAGE_BIN": str(self.root / "missing/firmware-image")},
        ):
            result = self.cli(self.root / "missing.zip", expected="0" * 64)
            self._refused(result)
            self.assertIn(
                "offline Rust firmware engine is unavailable or incompatible",
                result.stderr,
            )
            help_reply = _invoke(["--help"])
            self.assertEqual(help_reply.returncode, 0)
            self.assertIn("--expected-component-set", help_reply.stdout)

    def test_checkout_destination_is_refused_before_engine_resolution(self) -> None:
        output = HERE.parents[1] / self.root.name
        with patch.dict(
            os.environ,
            {"FRICO_FIRMWARE_IMAGE_BIN": str(self.root / "missing/firmware-image")},
        ):
            result = self.cli(
                self.root / "missing.zip", expected="0" * 64, output=output
            )
        self._refused(result)
        self.assertIn("Output must be outside the Frico checkout", result.stderr)
        self.assertFalse(output.exists())

    def test_public_verification_modes_require_one_explicit_pin(self) -> None:
        path = self.fixture()
        args = [
            "stage",
            "--ota",
            str(path),
            "--output",
            str(self.output),
            "--expected-target",
            "phoenix_ovs",
            "--expected-version",
            "5.13.8",
        ]
        pin = ["--expected-component-set", "b10113"]
        self._refused(_invoke(args + pin))
        for invalid in (args, args + pin + ["--expected-sha256", "0" * 64]):
            response = _invoke(invalid)
            self.assertEqual(response.returncode, 2)
            self.assertNotIn(str(path), response.stderr)
        self.assertFalse(self.output.exists())

    def test_engine_frame_hides_paths_and_preserves_exclusive_backup_fd_roles(
        self,
    ) -> None:
        private = str(self.root / "synthetic private ota.zip")
        request: _firmware_image.Inventory = {
            "operation": "inventory",
            "input": {
                "ota_hex": _firmware_image.encode_path(private),
                "target": "phoenix_ovs",
                "version": "5.13.8",
                "bluetooth": False,
                "verification": {"kind": "whole-archive", "sha256": "1" * 64},
            },
        }
        report = expected_summary("inventory", False)
        response = json.dumps(
            {"protocol": "frico.firmware-image.bridge.v1", "result": report}
        ).encode()
        with patch.object(
            _firmware_image, "run_engine", return_value=EngineResult(0, response)
        ) as launch:
            self.assertEqual(_firmware_image.firmware(request), report)
        call = launch.call_args
        self.assertEqual(call.args, (("python-v1",),))
        self.assertIs(call.kwargs["spec"], EngineSpec.FIRMWARE_IMAGE)
        self.assertNotIn("directory_verification", call.kwargs)
        frame = call.kwargs["payload"]
        length = int.from_bytes(frame[:4], "big")
        self.assertEqual(len(frame), 4 + length)
        self.assertEqual(json.loads(frame[4:])["command"], request)
        self.assertNotIn(private.encode(), frame)
        for wrong in (
            EngineResult(
                1,
                b'{"protocol":"frico.firmware-image.bridge.v1","stop_code":"unknown"}',
            ),
            EngineResult(0, response[:-1] + b',"result":null}'),
        ):
            with (
                patch.object(_firmware_image, "run_engine", return_value=wrong),
                self.assertRaises(_firmware_image.FirmwareEngineError),
            ):
                _firmware_image.firmware(request)
        with (
            patch("frico._engine._pinned_engine") as open_engine,
            self.assertRaises(EngineUnavailable),
        ):
            run_engine(
                ("python-v1",),
                timeout=1,
                output_limit=4096,
                spec=EngineSpec.FIRMWARE_IMAGE,
                directory_verification=VerifyArchiveAt(
                    "frico_allowlist_backup_v1", 3, 4, "0" * 64
                ),
            )
        open_engine.assert_not_called()

    def test_native_mdt_request_reads_a_noncontiguous_program_table(self) -> None:
        metadata = bytearray(mdt())
        struct.pack_into("<I", metadata, 28, 8192)
        struct.pack_into("<I", metadata, 56, 32768)
        with tempfile.TemporaryFile(dir=self.root) as file:
            file.write(metadata[:52])
            file.seek(8192)
            file.write(metadata[52:])
            file.flush()
            size = file.tell()
            self.assertEqual(
                _firmware_image.mdt_segments(file, size), {0: len(SEGMENT)}
            )
            file.seek(0)
            file.write(b"invalid")
            file.flush()
            with self.assertRaisesRegex(
                _firmware_image.FirmwareEngineError, "refused the MDT structure"
            ):
                _firmware_image.mdt_segments(file, size)


if __name__ == "__main__":
    unittest.main()
