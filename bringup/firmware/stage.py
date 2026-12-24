# SPDX-License-Identifier: MIT
"""Private firmware inventory and staging for the known PICO 4 BLOCK OTA."""

import argparse
import collections
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile
import zlib

from component_sets import COMPONENT_SETS
from containers import (
    BLUETOOTH, MAX_FILE, MIB, MODEM, TARGET, VERSION, Fat16, Refused,
    check_metadata, checked_zip, mdt_segments, member, open_ota, parent_fd,
    path_parts, require, require_local, stamp, verified_member, verify_digest, zip_entry_count,
)
from vendor import vendor_fs

FW = "usr/lib/firmware"
ZAP = f"{FW}/qcom/sm8250/pico/phoenix"
WIFI = f"{FW}/ath11k/QCA6390/hw2.0"
SENSORS = "usr/share/qcom/pico4/sensors"
AUDIO = "usr/share/qcom/pico4-audio"
ACDB = "usr/lib/pico4-audio/acdb"
MAX_SELECTED = 1024
MAX_OUTPUT = 256 * MIB
EXTERNAL = (
    "per-unit SLPI registry and registry version",
    "per-unit camera, IMU, and lens calibration",
    "runtime P4AC audio export and optional per-unit audio profile",
)


class Payloads:
    def __init__(self):
        self.files = {}
        self.counts = collections.Counter()
        self.size = 0

    def add(self, group, path, data):
        require(path not in self.files and 0 < len(data) <= MAX_FILE
                and len(self.files) < MAX_SELECTED and self.size + len(data) <= MAX_OUTPUT,
                "Conflicting or oversized firmware selection")
        self.files[path] = data
        self.size += len(data)
        self.counts[group] += 1

    def summary(self, mode):
        return {
            "schema": "frico.private_firmware.v1",
            "mode": mode,
            "target": TARGET,
            "version": VERSION,
            "files_by_subsystem": dict(sorted(self.counts.items())),
            "external_inputs": list(EXTERNAL),
        }


def _mdt(out, group, filesystem, source, destination, name):
    main = filesystem.read(f"{source}/{name}.mdt")
    segments = mdt_segments(main)
    out.add(group, f"{destination}/{name}.mdt", main)
    for index, size in segments.items():
        suffix = f"{name}.b{index:02d}"
        data = filesystem.read(f"{source}/{suffix}")
        require(len(data) == size, "Qualcomm split segment size did not match its MDT")
        out.add(group, f"{destination}/{suffix}", data)


def _modem(data, result):
    fs = Fat16(data)
    for dsp in ("adsp", "slpi", "cdsp"):
        _mdt(result, f"dsp-{dsp}", fs, "image", FW, dsp)
    for name in ("adspr.jsn", "adspua.jsn", "slpir.jsn", "slpius.jsn"):
        data = fs.read(f"image/{name}", optional=True)
        if data is not None:
            result.add("dsp-adsp" if name.startswith("adsp") else "dsp-slpi", f"{FW}/{name}", data)

    for source, target in (("amss20.bin", "amss.bin"), ("m3.bin", "m3.bin"), ("bdwlanq.elf", "board.bin")):
        data = fs.read(f"image/qca6390/{source}")
        if target == "board.bin":
            require(data.startswith(b"\x7fELF"), "Expected a stock ath11k API 1 board payload")
        result.add("wifi-qca6390", f"{WIFI}/{target}", data)


def _bluetooth(data, result):
    bt = Fat16(data)
    for name in ("htbtfw20.tlv", "htnv20.bin"):
        result.add("bluetooth-qca6390", f"{FW}/qca/{name}", bt.read(f"image/{name}"))


def _select_flat(out, fs, role, source, destination, name_filter, validate=None):
    listing = fs.listing(source)
    selected = [name.decode("ascii") for name in sorted(listing) if name_filter.fullmatch(name)]
    require(0 < len(selected) <= 512, "Expected allowlisted vendor files were missing or too numerous")
    results = set()
    for name in selected:
        data = fs.read(f"{source}/{name}")
        if validate is not None:
            results.add(validate(data))
        out.add(role, f"{destination}/{name}", data)
    return results


def _acdb(data):
    require(len(data) >= 32 and data.startswith(b"QCMSNDDB") and data[16:20] in {b"GCDB", b"AVDB"},
            "Vendor audio database does not match the Frico ACDB contract")
    return data[16:20]


def _vendor(fs, out):
    _mdt(out, "adreno650", fs, "firmware", ZAP, "a650_zap")
    for name in ("a650_sqe.fw", "a650_gmu.bin"):
        out.add("adreno650", f"{FW}/qcom/{name}", fs.read(f"firmware/{name}"))
    out.add("sensors", f"{SENSORS}/sns_reg.conf", fs.read("etc/sensors/sns_reg_config"))
    _select_flat(out, fs, "sensors", "etc/sensors/config", f"{SENSORS}/config",
                 re.compile(rb"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}\.json"))
    out.add("audio", f"{AUDIO}/acdb/adsp_avs_config.acdb",
            fs.read("etc/acdbdata/adsp_avs_config.acdb"))
    _select_flat(out, fs, "audio", "lib/rfsa/adsp", f"{AUDIO}/dsp/adsp",
                 re.compile(rb"(?:lib)?capi[a-zA-Z0-9_.-]{1,100}\.so"))
    sami = fs.read("lib/rfsa/adsp/sami_audio_config.json", optional=True)
    if sami is not None:
        out.add("audio", f"{AUDIO}/dsp/adsp/sami_audio_config.json", sami)
    tags = _select_flat(out, fs, "audio", "etc/acdbdata/wsa8810/base/MTP", ACDB,
                        re.compile(rb"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}\.acdb"), _acdb)
    require(tags == {b"GCDB", b"AVDB"}, "Vendor audio databases lack a required ACDB type")


def collect(archive, *, bluetooth=False):
    result = Payloads()
    _modem(member(archive, MODEM, 384 * MIB), result)
    if bluetooth:
        _bluetooth(member(archive, BLUETOOTH, 16 * MIB), result)
    with vendor_fs(archive) as fs:
        _vendor(fs, result)
    return result


def _collect_component_set(archive, reference, *, bluetooth):
    modem = verified_member(archive, MODEM, reference.modem, "Modem")
    bt = verified_member(archive, BLUETOOTH, reference.bluetooth, "Bluetooth")
    result = Payloads()
    with vendor_fs(archive, expected=reference.vendor) as fs:
        _modem(modem, result)
        if bluetooth:
            _bluetooth(bt, result)
        _vendor(fs, result)
    return result


def _put(root, relative, data):
    folder = os.dup(root)
    try:
        parts = relative.split("/")
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=folder)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)
            os.close(folder)
            folder = child
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=folder)
        with os.fdopen(fd, "wb") as file:
            file.write(data)
    finally:
        os.close(folder)


def publish(output, payloads):
    parts = path_parts(output)
    path = Path(output)
    repo = Path(__file__).resolve().parents[2]
    require(not path.is_relative_to(repo), "Output must be outside the Frico checkout")
    directory = parent_fd(parts)
    name = parts[-1]
    created = False
    try:
        require_local(directory)
        parent_stat = os.fstat(directory)
        require(parent_stat.st_uid == os.geteuid() and not parent_stat.st_mode & 0o022,
                "Output parent must be owned by the caller and not writable by others")
        os.mkdir(name, 0o700, dir_fd=directory)
        created = True
        root = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            for relative, data in payloads.files.items():
                _put(root, relative, data)
            manifest = json.dumps(payloads.summary("stage"), indent=2) + "\n"
            _put(root, "firmware-manifest.json", manifest.encode("ascii"))
        finally:
            os.close(root)
    except BaseException:
        if created:
            shutil.rmtree(name, dir_fd=directory)
        raise
    finally:
        os.close(directory)


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        super().error("Invalid arguments; use --help")


def main(argv=None):
    if sys.version_info < (3, 11):
        print("Firmware staging refused: Python 3.11 or newer is required", file=sys.stderr)
        return 1
    if (not getattr(shutil.rmtree, "avoids_symlink_attacks", False)
            or "dir_fd" not in inspect.signature(shutil.rmtree).parameters):
        print("Firmware staging refused: descriptor-anchored cleanup is unavailable", file=sys.stderr)
        return 1

    parser = QuietParser(description=__doc__)
    parser.add_argument("mode", choices=("inventory", "stage"))
    parser.add_argument("--ota", required=True, help="absolute path to the owner-approved stock ZIP")
    verification = parser.add_mutually_exclusive_group(required=True)
    verification.add_argument("--expected-sha256", help="independently recorded whole ZIP SHA-256")
    verification.add_argument("--expected-component-set", choices=tuple(COMPONENT_SETS),
                              help="verify against a public set of three firmware component hashes")
    parser.add_argument("--expected-target", required=True, help="expected OTA product (phoenix_ovs)")
    parser.add_argument("--expected-version", required=True, help="expected OTA version (5.13.8)")
    parser.add_argument("--bluetooth", action="store_true", help="include the optional QCA6390 UART firmware")
    parser.add_argument("--output", help="new absolute private destination, required only for stage")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        require(os.geteuid() != 0, "Run only as an unprivileged owner")
        require(bool(args.output) == (args.mode == "stage"), "--output is required only for stage")
        if args.output:
            path_parts(args.output)
        reference = COMPONENT_SETS.get(args.expected_component_set)
        with open_ota(args.ota) as source:
            initial = os.fstat(source.fileno())
            before = stamp(initial)
            if reference is not None:
                require(initial.st_size == reference.archive_size,
                        "ZIP length did not match the selected component set")
            entries = zip_entry_count(source)
            if reference is None:
                verify_digest(source, args.expected_sha256)
            with zipfile.ZipFile(source) as archive:
                require(len(archive.infolist()) == entries, "ZIP entry count did not match")
                check_metadata(archive, args.expected_target, args.expected_version)
                checked_zip(archive, crc=True)
                if reference is None:
                    payloads = collect(archive, bluetooth=args.bluetooth)
                else:
                    payloads = _collect_component_set(archive, reference, bluetooth=args.bluetooth)
            require(before == stamp(os.fstat(source.fileno())), "OTA changed during verification")
        if args.output:
            publish(args.output, payloads)
        summary = payloads.summary(args.mode)
        if reference is not None:
            summary["verification"] = {
                "scope": "firmware_component_sha256",
                "component_set": args.expected_component_set,
                "whole_zip_sha256_verified": False,
            }
        print(json.dumps(summary, sort_keys=True))
        return 0
    except Refused as exc:
        print(f"Firmware staging refused: {exc}", file=sys.stderr)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile, zlib.error):
        print("Firmware staging refused: invalid input, unavailable capability, or local I/O failure",
              file=sys.stderr)
    except KeyboardInterrupt:
        print("Firmware staging interrupted", file=sys.stderr)
        return 130
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
