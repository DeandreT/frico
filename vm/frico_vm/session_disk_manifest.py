# SPDX-License-Identifier: MIT
"""Pin the curated session, its disk image, and the launch verifier."""

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Final, cast

from ._session_disk_image import FilePin, SessionDiskPin
from .curated_boot_fixture import CURATED_BOOT_WITNESS
from .curated_boot_qemu import KERNEL_CMDLINE
from .curated_boot_user_audio import AudioMode

SCHEMA: Final = "frico.session-disk.v1"
PROFILE: Final = "foss-compose-user-xr-audio-disk-v1"
DISK_FILENAME: Final = "frico-session-qemu.img"
MANIFEST_FILENAME: Final = "manifest.json"
MANIFEST_MAX: Final = 16 * 1024
FRAME_VERIFIER: Final = "user-gamescope-frames"
FRAME_VERIFIER_MAX: Final = 8 * 1024**2
FIRMWARE_SHA256: Final = (
    "677348582906a57601d7252dbf31e3195284ce0dbf759228698f85e1625031c0"
)
BOOTARGS_SHA256: Final = hashlib.sha256(KERNEL_CMDLINE.encode("ascii")).hexdigest()
MIB: Final = 1024**2
RAM_BYTES: Final = 2816 * MIB
ROOT_BYTES: Final = 1024 * MIB
DISK_BYTES: Final = 2050 * MIB
INITRD_MAX: Final = 512 * MIB
KERNEL_MAX: Final = 256 * MIB
KERNEL_LOAD: Final = 0x44000000
INITRD_LOAD: Final = 0x60000000
RAM_START: Final = 0x40000000
FDT_HIGH: Final = 0x90000000
# Reserve at least 1 GiB after counting the resident kernel, the complete
# compressed ramdisk, and every decoded newc byte at once.
GUEST_RESERVE: Final = 1024 * MIB
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)


class SessionDiskError(RuntimeError):
    """Refuse an unverified image, session policy, or guest proof."""


@dataclass(frozen=True, slots=True)
class SessionManifest:
    mode: AudioMode
    image: SessionDiskPin
    witness_sha256: str
    graphics_manifest_sha256: str
    xr_manifest_sha256: str
    audio_client_sha256: str
    frame_verifier: FilePin
    kernel_resident_bytes: int
    unpacked_initramfs_bytes: int

    def encode(self) -> bytes:
        record: dict[str, object] = {
            "schema": SCHEMA,
            "profile": PROFILE,
            "guest_source_bundle_sha256": CURATED_BOOT_WITNESS.guest_source_bundle_sha256,
            "firmware_sha256": FIRMWARE_SHA256,
            "guest_ram_mib": RAM_BYTES // MIB,
            "boot_ready": False,
            "flashable_image": False,
            "pico4_hardware_booted": False,
            "suitable_for_device_deployment": False,
            **asdict(self),
        }
        return (
            json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n"
        ).encode()

    @property
    def ready_record(self) -> bytes:
        return (
            f"FRICO_SESSION_DISK_READY {PROFILE} {self.mode} "
            f"{self.image.root.sha256} {self.witness_sha256}"
        ).encode("ascii")

    @property
    def layout_record(self) -> bytes:
        end = INITRD_LOAD + self.image.initramfs.size_bytes
        return f"FRICO_SESSION_DISK_LAYOUT {INITRD_LOAD:08x} {end:08x}".encode("ascii")


def _record(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != fields:
        raise SessionDiskError("session_manifest_fields")
    return cast("dict[str, object]", value)


def _digest(value: object) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise SessionDiskError("session_manifest_digest")
    return value


def _number(value: object, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise SessionDiskError("session_manifest_size")
    return value


def parse_mode(value: object) -> AudioMode:
    if value == "routed":
        return "routed"
    if value == "no-wireplumber":
        return "no-wireplumber"
    raise SessionDiskError("session_manifest_mode")


def _file_pin(value: object, lower: int, upper: int) -> FilePin:
    pin = _record(value, {"size_bytes", "sha256"})
    return FilePin(_number(pin["size_bytes"], lower, upper), _digest(pin["sha256"]))


def _image_pin(value: object) -> SessionDiskPin:
    pin = _record(
        value,
        {
            "disk",
            "boot_partition_sha256",
            "root",
            "kernel",
            "initramfs",
            "boot_script_sha256",
            "bootargs_sha256",
        },
    )
    if pin["bootargs_sha256"] != BOOTARGS_SHA256:
        raise SessionDiskError("session_manifest_bootargs")
    return SessionDiskPin(
        disk=_file_pin(pin["disk"], DISK_BYTES, DISK_BYTES),
        boot_partition_sha256=_digest(pin["boot_partition_sha256"]),
        root=_file_pin(pin["root"], ROOT_BYTES, ROOT_BYTES),
        kernel=_file_pin(pin["kernel"], 64, KERNEL_MAX),
        initramfs=_file_pin(pin["initramfs"], 1, INITRD_MAX),
        boot_script_sha256=_digest(pin["boot_script_sha256"]),
        bootargs_sha256=BOOTARGS_SHA256,
    )


def parse_manifest(data: bytes, expected_sha256: str) -> SessionManifest:
    if not 0 < len(data) <= MANIFEST_MAX or hashlib.sha256(data).hexdigest() != _digest(
        expected_sha256
    ):
        raise SessionDiskError("session_manifest_pin")
    try:
        doc = _record(
            json.loads(data),
            {
                "schema",
                "profile",
                "guest_source_bundle_sha256",
                "firmware_sha256",
                "guest_ram_mib",
                "boot_ready",
                "flashable_image",
                "pico4_hardware_booted",
                "suitable_for_device_deployment",
                *SessionManifest.__annotations__,
            },
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise SessionDiskError("session_manifest_json") from exc
    image = _image_pin(doc["image"])
    resident = _number(
        doc["kernel_resident_bytes"], image.kernel.size_bytes, KERNEL_MAX
    )
    unpacked = _number(
        doc["unpacked_initramfs_bytes"],
        image.initramfs.size_bytes,
        RAM_BYTES - GUEST_RESERVE - resident - image.initramfs.size_bytes,
    )
    manifest = SessionManifest(
        mode=parse_mode(doc["mode"]),
        image=image,
        witness_sha256=_digest(doc["witness_sha256"]),
        graphics_manifest_sha256=_digest(doc["graphics_manifest_sha256"]),
        xr_manifest_sha256=_digest(doc["xr_manifest_sha256"]),
        audio_client_sha256=_digest(doc["audio_client_sha256"]),
        frame_verifier=_file_pin(doc["frame_verifier"], 1, FRAME_VERIFIER_MAX),
        kernel_resident_bytes=resident,
        unpacked_initramfs_bytes=unpacked,
    )
    # Re-encode constants as well as the typed fields. This also refuses
    # duplicate keys and noncanonical encodings even with an otherwise valid pin.
    if manifest.encode() != data:
        raise SessionDiskError("session_manifest_identity")
    return manifest
