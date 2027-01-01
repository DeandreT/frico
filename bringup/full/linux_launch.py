# SPDX-License-Identifier: MIT
"""Inspect fixed launch inputs in an offline, unpacked Frame root."""

import argparse
import hashlib
from io import BufferedReader
import json
from pathlib import Path
import stat
import tarfile

ARCHIVE = "usr/lib/steam/steam.tar.zst"
ARCHIVE_SHA = "c81b576cf6fef747099363a68644fe048b044da465f4ded3ecabd913fc79f148"
PROVIDER = "usr/share/guestos/fex-mesa"
DESCRIPTOR_SHA = "ee9a8cdc6c19a194246c4e8695245ec84a72d85e5c907278a9c82a73cc44c8e7"
LAUNCHERS = {
    "usr/share/deckard/RUNSTEAM.sh": "4bbfbcafad27a886e7be17ba7e18d524fc989043d053146d5d5cfdd50464b01c",
    "usr/bin/FEXBash": "8a907f46e455bf26d6bf2f2c09cf28e4aed6e2105a74c870a3d61c49b554e2d1",
}
DEFAULT = "0.3.0"
PROFILES = {
    DEFAULT: {**LAUNCHERS, ARCHIVE: ARCHIVE_SHA},
    "0.5.11": {
        **LAUNCHERS,
        "usr/share/deckard/RUNSTEAM.sh": "bfa88563b2eab917ba915b3d2434fdd428631b665e68f4d0bb83a179c6a71569",
        ARCHIVE: "835e745be9524f2a21140984ae6c20e5b49d1b0ac34acf3d3544a67e13713df2",
        f"{PROVIDER}/usr/share/vulkan/icd.d/freedreno_icd.x86_64.json": "e3fb2da22eb2ab3910f328e8b706194be6d08ed87df23c1ca05d5c8f59a1ebfa",
        f"{PROVIDER}/usr/share/vulkan/icd.d/freedreno_icd.x86.json": "e0faacf45b9953cf67d049339ae8a94178b471265a29a10eee05017db2c0bd34",
        f"{PROVIDER}/usr/lib/libvulkan_freedreno.so": "0b2a47a3b8187867529fa4550bb32010985872ca143261f41f7ce08fa09da257",
        f"{PROVIDER}/usr/lib32/libvulkan_freedreno.so": "e2679ddd7d29718e85f278f25077105482f48b13f7649f0a366bf95e75d0d6b2",
    },
}
# RUNSTEAM.sh creates these aliases at startup. Never inspect a user home.
TARGETS = {
    "sdkarm64/steam-launch-wrapper": "linuxarm64/steam-launch-wrapper",
    "binarm64/reaper": "steamrtarm64/reaper",
}
DOWNLOADS = (
    "steamapps/common/FEX-Emu/fex-compat-tool",
    "steamapps/common/FEX-Emu/usr/bin/FEXBash",
    "steamapps/common/SteamLinuxRuntime_4/run",
)


def supplied(root: Path, name: str, *, directory: bool = False) -> Path:
    """Never follow guest links into the host. Input is a quiescent tree."""
    path = root
    parts = Path(name).parts
    for index, part in enumerate(parts):
        path /= part
        mode = path.lstat().st_mode
        if directory or index < len(parts) - 1:
            if not stat.S_ISDIR(mode) or mode & 0o555 != 0o555:
                raise ValueError(f"missing directory access or redirected: {name}")
        elif not stat.S_ISREG(mode) or mode & 0o444 != 0o444:
            raise ValueError(f"unreadable or redirected: {name}")
    return path


def check_elf(header: bytes, bits: int, machine: int, label: str) -> None:
    if (
        len(header) < 20
        or header[:7] != b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1])
        or header[16:18] != b"\x03\x00"  # ET_DYN (PIE or shared object)
        or int.from_bytes(header[18:20], "little") != machine
    ):
        raise ValueError(f"wrong ELF architecture: {label}")


def provider(root: Path, profile: str = DEFAULT) -> None:
    # The pin fixes root="./" and both architectures' fallback, DRI and
    # gconv directories. Do not accept arbitrary paths from a descriptor.
    descriptor = supplied(root, f"{PROVIDER}/graphics_provider.json")
    if hashlib.sha256(descriptor.read_bytes()).hexdigest() != DESCRIPTOR_SHA:
        raise ValueError("unrecognized graphics provider")
    for arch, lib, bits, machine in (
        ("x86_64", "lib", 64, 62),
        ("x86", "lib32", 32, 3),
    ):
        for suffix in ("", "/dri", "/gconv"):
            supplied(root, f"{PROVIDER}/usr/{lib}{suffix}", directory=True)
        name = f"{PROVIDER}/usr/share/vulkan/icd.d/freedreno_icd.{arch}.json"
        raw = supplied(root, name).read_bytes()
        if (
            profile != DEFAULT
            and hashlib.sha256(raw).hexdigest() != PROFILES[profile][name]
        ):
            raise ValueError(f"unrecognized Freedreno ICD: {arch}")
        icd = json.loads(raw)
        target = f"/usr/{lib}/libvulkan_freedreno.so"
        if icd["ICD"]["library_path"] != target:
            raise ValueError(f"unexpected ICD target: {arch}")
        with supplied(root, PROVIDER + target).open("rb") as stream:
            if profile != DEFAULT:
                pinned(stream, PROFILES[profile][PROVIDER + target])
                stream.seek(0)
            check_elf(stream.read(20), bits, machine, arch)


def bootstrap(archive: tarfile.TarFile) -> None:
    directories = {name.split("/")[0] for name in TARGETS.values()}
    required = directories.union(TARGETS.values())
    for member in archive:
        name = member.name.removeprefix("./")
        if name in DOWNLOADS:
            raise ValueError("unexpected managed tool in bootstrap")
        if name not in required:
            continue
        required.remove(name)
        if member.mode != 0o755:
            raise ValueError(f"unexpected bootstrap permissions: {name}")
        if name in directories:
            if not member.isdir():
                raise ValueError(f"redirected bootstrap directory: {name}")
            continue
        if not member.isfile() or member.size < 64:
            raise ValueError(f"invalid bootstrap target: {name}")
        stream = archive.extractfile(member)
        if stream is None:
            raise ValueError(f"missing bootstrap content: {name}")
        with stream:
            check_elf(stream.read(20), 64, 183, name)
    if required:
        raise ValueError("missing bootstrap paths: " + ", ".join(sorted(required)))


def pinned(stream: BufferedReader, digest: str) -> None:
    if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
        raise ValueError("unrecognized Frame input")


def inspect(root: Path, *, profile: str = DEFAULT) -> dict[str, object]:
    if profile not in PROFILES:
        raise ValueError("unknown Frame launch profile")
    pins = PROFILES[profile]
    if not root.is_absolute() or root.resolve(strict=True) != root or root == Path("/"):
        raise ValueError("use a physical, absolute offline root")
    for name in LAUNCHERS:
        path = supplied(root, name)
        if stat.S_IMODE(path.stat().st_mode) != 0o755:
            raise ValueError(f"unexpected launcher permissions: {name}")
        with path.open("rb") as stream:
            pinned(stream, pins[name])
    provider(root, profile)
    with supplied(root, ARCHIVE).open("rb") as stream:
        pinned(stream, pins[ARCHIVE])
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r|*") as archive:
            bootstrap(archive)
    return {
        "bootstrap_aarch64_0755": TARGETS,
        "provider_layout": ["x86_64", "i386"],
        "not_in_bootstrap": DOWNLOADS,
        "installed_access": "unknown",
        "managed_launch": "unverified",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-root", required=True, type=Path)
    parser.add_argument("--profile", choices=PROFILES, default=DEFAULT)
    args = parser.parse_args()
    try:
        report = inspect(args.base_root, profile=args.profile)
    except PermissionError:
        parser.exit(2, "Offline source access unknown: permission denied\n")
    except FileNotFoundError:
        parser.exit(1, "Missing supplied path in offline root\n")
    except (json.JSONDecodeError, UnicodeError, KeyError, TypeError):
        parser.exit(1, "Invalid supplied graphics descriptor\n")
    except ValueError as exc:
        parser.exit(1, f"Launch input check failed: {exc}\n")
    except (OSError, tarfile.TarError) as exc:
        parser.exit(1, f"Launch input check failed: {type(exc).__name__}\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
