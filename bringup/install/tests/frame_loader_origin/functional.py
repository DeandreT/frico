# SPDX-License-Identifier: MIT
"""Optional public user-mode control. Never run the installed verifier."""

import hashlib
from pathlib import Path
import re
import struct
import subprocess as sp
import tempfile

SONAME = "libvulkan.so.1"
LEAF = "libvulkan.so.1.4.309"
PINS = {
    "frame": "aa5b75c7984d7d4169422ba7eab2fc013f2f186fb6fd627660c16225e23f60b6",
    "steamrt4": "22b6ce3145007566e3e47ce1f379135ba9b83e734cba2edc2d0c3e1b28ffeea7",
}
# Exact file offset, virtual address and file size of the sole RX PT_LOAD.
RX = {"frame": "39368 49368 50c98", "steamrt4": "0 0 8d744"}
MANIFEST = "usr/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.aarch64.json"
LIB = "usr/lib/libVkLayer_FROG_gamescope_wsi_aarch64.so"
JSON_PIN = "4d2341c975524bfe2b13bca4febf0f3e6d2eb53430d5984d82fdafa92fc0b90f"
SO_PIN = "485072be02e7a997606483c9fe976c57a5d92a4cd46fd302b6e98950911059e9"


def pinned(path: Path, digest: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("unapproved public input")
    return data


def validate(
    provider: str, lines: list[str], log: str, manifest: Path, status: int
) -> None:
    expected = [
        "SELECTED libvulkan.so.1",
        "OWNER vkCreateInstance vkEnumerateInstanceLayerProperties",
        "LISTED 1",
        "VISIBLE pinned",
        "RX " + RX[provider],
        "CLOSED",
    ]
    if lines != expected or status:
        raise ValueError(f"{provider}: incomplete functional discovery or exit")
    found = {
        path
        for path in re.findall(r"Found manifest file (/[^ \n]+) \(file version ", log)
        if "/vulkan/implicit_layer.d/" in path
    }
    if (
        found != {str(manifest)}
        or 'Insert instance layer "VK_LAYER_FROG_gamescope_wsi_aarch64"' in log
    ):
        raise ValueError("unexpected implicit discovery or insertion")


def run(links: Path) -> None:
    base = Path.cwd()
    host = base / "frame"
    runtime = (
        base
        / "SteamLinuxRuntime_4-arm64/steamrt4_platform_4.0.20261110.268882/files/lib/aarch64-linux-gnu"
    )
    manifest = host / MANIFEST
    pinned(manifest, JSON_PIN)
    pinned(host / LIB, SO_PIN)
    directories = {"frame": host / "usr/lib", "steamrt4": runtime}
    refs = {
        key: pinned(dirpath / LEAF, PINS[key]) for key, dirpath in directories.items()
    }
    (links / SONAME).symlink_to(runtime / LEAF)
    for key, search in (("frame", host / "usr/lib"), ("steamrt4", links)):
        alias = search / SONAME
        if not alias.samefile(directories[key] / LEAF):
            raise ValueError("unexpected SONAME")
        command = [
            "qemu-aarch64",
            runtime / "ld-linux-aarch64.so.1",
            "--inhibit-cache",
            "--library-path",
            f"{search}:{runtime}",
            base / "functional",
        ]
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(base),
            "XDG_DATA_DIRS": str(host / "usr/share"),
            "VK_LOADER_DEBUG": "layer,info",
        }
        other = "steamrt4" if key == "frame" else "frame"
        for name, ref, ack, refusal in (
            (alias, refs[key], b"A", ""),
            (directories[other] / LEAF, refs[key], b"A", "selection"),
            (alias, refs[other], b"A", "visible"),
            (alias, refs[key], b"", "close"),
        ):
            result = sp.run(
                [*command, name],
                env=env,
                input=struct.pack("<I", len(ref)) + ref + ack,
                capture_output=True,
                timeout=30,
                check=False,
            )
            lines = result.stdout.decode().splitlines()
            if refusal:
                if result.returncode != 1 or lines[-1:] != ["REFUSED " + refusal]:
                    raise ValueError(f"missing {refusal} refusal")
                print(key, "refused", refusal)
                continue
            print(key, *lines, "exit", result.returncode, sep=" | ")
            validate(
                key,
                lines,
                result.stderr.decode(errors="replace"),
                manifest,
                result.returncode,
            )
            print(key, "public implicit manifest and library pinned; discovery matched")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        run(Path(tmp))
