# SPDX-License-Identifier: MIT
"""Export only the Linux x86-64 dependencies missing from the desktop layer."""

import argparse
import io
import json
from pathlib import Path
import tarfile

from . import guest_fex as f
from . import guest_fex_vulkan as vk
from . import guest_gamescope as g
from . import guest_wine_desktop as desktop
from .guest_compose import directory


def export_layer(base: Path, packages: Path, work: Path) -> dict[str, str]:
    def prepare(src: Path, archive: g.Initrd) -> None:
        # The API library itself needs these compatibility objects before
        # it can even attempt to load the runtime's GL/UUID-dependent client.
        with directory(base) as fd:
            for name in (f.X86, f.X86 + ".sig"):
                f.snapshot(fd, name, src)
        f.verify_arch(src)
        data = g.decompress_zstd(src / f.X86)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for name in ("libdl.so.2", "libpthread.so.0", "librt.so.1"):
                payload = f.member(tar, "usr/lib/" + name)
                vk.machine(payload, 62)
                archive.file("rootfs/usr/lib/" + name, payload)
        pins: list[desktop.Package] = json.loads(
            (vk.VM / "manifests/wine_openvr.json").read_bytes()
        )
        with directory(packages) as fd:
            desktop.package_files(fd, src, archive, pins)

    return desktop.write_layer(work, "wine-openvr.cpio.gz", prepare)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("base", "packages", "work"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(export_layer(args.base, args.packages, args.work)))
