# SPDX-License-Identifier: MIT
"""Inspect fixed launch inputs in an offline, unpacked Frame 0.3.0 root."""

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


def provider(root: Path) -> None:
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
        icd = json.loads(supplied(root, name).read_bytes())
        target = f"/usr/{lib}/libvulkan_freedreno.so"
        if icd["ICD"]["library_path"] != target:
            raise ValueError(f"unexpected ICD target: {arch}")
        with supplied(root, PROVIDER + target).open("rb") as stream:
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


def inspect(root: Path) -> dict[str, object]:
    if not root.is_absolute() or root.resolve(strict=True) != root or root == Path("/"):
        raise ValueError("use a physical, absolute offline root")
    for name, digest in LAUNCHERS.items():
        path = supplied(root, name)
        if stat.S_IMODE(path.stat().st_mode) != 0o755:
            raise ValueError(f"unexpected launcher permissions: {name}")
        with path.open("rb") as stream:
            pinned(stream, digest)
    provider(root)
    with supplied(root, ARCHIVE).open("rb") as stream:
        pinned(stream, ARCHIVE_SHA)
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
    args = parser.parse_args()
    try:
        report = inspect(args.base_root)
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
