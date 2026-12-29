# SPDX-License-Identifier: MIT
"""Run from repo root with PYTHONPATH=vm:system/src and private staged inputs."""

import base64
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Protocol, cast

from frico_vm import guest_gamescope as vm
from frico_vm._guest_gamescope_init import validate_init_elf

HERE = Path(__file__).resolve().parent
REPLACEMENTS = {
    "overpressure-gamescope": (
        "gamescope-3.16.28-1-aarch64.pkg.tar.zst",
        "6ca72688f631c21f63b39cb554416575a873001228cf30cb13ece5c181e34cd3",
    ),
    "systemd-libs": (
        "systemd-libs-263-1-aarch64.pkg.tar.xz",
        "bc56125b0f8a1c2b2d11b3d8cdc8a46cc6353096ca73f10218e15efe1420de9a",
    ),
    "seatd": (
        "seatd-0.9.3-2-aarch64.pkg.tar.xz",
        "a928cf9d42cea0e2c61239e8b87b6d62a39fb0b4aee886d83a77ed51070619f0",
    ),
    "libjpeg-turbo": (
        "libjpeg-turbo-3.2.2-1-aarch64.pkg.tar.xz",
        "5afff24fcfb1ba6176158ecfc9262355b4ffc3db146885f366ab54a9802d76f6",
    ),
}


def prepare(work: Path) -> Path:
    pins = json.loads(vm.PINS.read_text())
    manifest = vm.load_manifest()
    kernel = manifest.select_kernel(pins["bootstrap"]["kernel_profile"])
    busybox = next(p for p in manifest.packages if p.name == "busybox")
    pins["expected_members"].update(
        {
            "usr/bin/busybox": manifest.expected_member_digests[
                "usr/bin/busybox"
            ].sha256,
            "usr/bin/gamescope": "45a4057095103258d0e673f1c7297265d323c8d102bddbe4ccca53e792ad2e87",
            "usr/bin/gamescopectl": "3399a6578824c4b9103ad382c71e75868904bc09d67cba898d8de50b01521d29",
            "usr/bin/gamescopereaper": "4d458ef5e27b9571c1be129ea1cc818ae10f0db9b095f94d49a4ab305ca1a57e",
        }
    )
    packages = pins["packages"]
    for package in packages:
        name = package["name"]
        if name in REPLACEMENTS:
            package["filename"], package["sha256"] = REPLACEMENTS[name]
        if name == "overpressure-gamescope":
            # Frame ships the three pinned executables without the Lua tree.
            vm.require(
                package.pop("trees") == ["usr/share/gamescope/scripts"], "scripts"
            )
        if name == "systemd-libs":
            package["files"] = [
                "usr/lib/libsystemd.so.0.46.0",
                "usr/lib/libudev.so.1.7.16",
            ]
            for path in package["files"]:
                pins["runtime_links"][path.rsplit(".", 2)[0]] = "/" + path
    packages.append(
        {
            "filename": busybox.filename,
            "sha256": busybox.sha256,
            "files": ["usr/bin/busybox"],
        }
    )
    source = work / "pinned"
    for pin in [*packages, {"filename": kernel.filename, "sha256": kernel.sha256}]:
        vm.require(
            vm.sha256_file(source / pin["filename"])[1] == pin["sha256"],
            pin["filename"],
        )

    def extend(archive: vm.Initrd) -> None:
        python = work / "python-3.14.10-1-aarch64.pkg.tar.xz"
        size, digest = vm.sha256_file(python)
        vm.require(
            digest
            == "4bb8ee4728ff1a4fb1e40ec24d5daf368e31f58d13e0966060f2aad14bdc3099",
            "python",
        )
        members = subprocess.check_output(
            ["bsdtar", "-tf", python], text=True
        ).splitlines()
        files = ["usr/bin/python3.14", "usr/lib/libpython3.14.so.1.0"]
        files.extend(
            p
            for p in members
            if p.startswith("usr/lib/python3.14/")
            and (p.endswith(".py") or ("/lib-dynload/" in p and p.endswith(".so")))
        )
        vm.extract_package(
            python,
            {"filename": python.name, "size": size, "sha256": digest, "files": files},
            archive,
            {},
        )
        archive.file("seat_capture.py", (HERE / "seat_capture.py").read_bytes())
        for name, dest in [
            ("seat-capture", "usr/libexec/seat-capture"),
            ("stock-overlay", "stock-overlay"),
        ]:
            data = (work / name).read_bytes()
            vm.validate_aarch64_elf_bytes(data, name)
            archive.file(dest, data, 0o755)

    init = (work / "init").read_bytes()
    validate_init_elf(init)
    scripts = {
        "init": init,
        "guest-run": (HERE / "stock_overlay_guest.py").read_bytes(),
    }
    return vm.assemble(
        work, pins, packages, kernel, guest_scripts=scripts, extend=extend
    )


class _OverlayImage(Protocol):
    def getcolors(self, maxcolors: int, /) -> object: ...
    def getpixel(self, xy: tuple[int, int], /) -> tuple[int, int, int, int]: ...


def score(frames: list[bytes]) -> None:
    vm.require(len(frames) == 2, "capture count")
    for i, png in enumerate(frames):
        # The VM decoder returns a Pillow RGBA image through a narrower protocol.
        image = cast(_OverlayImage, vm.decode_png_rgba(png, (320, 240)))
        print("decoded", i, image.getcolors(16), vm.sha256(png))
        patch = [(255, 0, 0, 255), (0, 255, 0, 255)][i]
        for y in range(240):
            for x in range(320):
                expected = (0, 0, 255, 255) if x < 160 else (255, 255, 0, 255)
                if 40 <= x < 120 and 60 <= y < 180:
                    expected = patch
                vm.require(image.getpixel((x, y)) == expected, f"frame {i} at {x},{y}")


def main(work: Path) -> None:
    guest = prepare(work)
    start = time.monotonic()
    status, output = vm.run_bounded(
        vm.qemu_command(guest),
        timeout=vm.GUEST_TIMEOUT,
        limit=vm.MAX_CONSOLE_BYTES,
        label="guest",
    )
    print("QEMU", status, time.monotonic() - start)
    frames = []
    for line in output.splitlines():
        if line.startswith(b"PNG "):
            _, index, encoded = line.split()
            vm.require(index == str(len(frames)).encode(), "sequence")
            frames.append(base64.b64decode(encoded, validate=True))
        else:
            print(line.decode(errors="replace"))
    score(frames)
    for control in [frames[::-1], [frames[0]] * 2]:
        try:
            score(control)
        except vm.SmokeError:
            continue
        raise RuntimeError("accepted stale or reordered patch")
    vm.require(
        status == 0
        and all(
            marker in output
            for marker in [
                b"selecting physical device 'llvmpipe",
                b"Starting Xwayland on :0",
                b"FIXTURE_EXIT 0",
                b"GAMESCOPE_EXIT 0 ",
                b"FRICO_INIT_RESULT=0",
                b"FRICO_SHUTDOWN=poweroff",
                b"FRICO_NO_NETWORK_OR_GPU=yes",
            ]
        ),
        "renderer or shutdown",
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
