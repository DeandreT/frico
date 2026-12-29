# SPDX-License-Identifier: MIT
"""QEMU user-mode controls only. No pressure-vessel or guest mount claims."""

from pathlib import Path
import subprocess as sp
import tempfile

from displayless import LOADER
from evidence import LIB, Trace, require
import seat


def main(links: Path) -> None:
    base = Path.cwd()
    host = base / "frame"
    platform = (
        base / "SteamLinuxRuntime_4-arm64/steamrt4_platform_4.0.20261110.268882/files"
    )
    runtime = platform / "lib/aarch64-linux-gnu"
    require(seat.digest(host / seat.MANIFEST) == seat.JSON_PIN, "manifest")
    require(seat.digest(host / "usr/lib" / LIB) == seat.SO_PIN, "layer")
    for name, directory in (("frame", host / "usr/lib"), ("steamrt4", runtime)):
        path = directory / LOADER.name
        require(seat.LOADER_PINS[seat.digest(path)] == name, "provider")
        # The platform depot stores this SONAME link only in usr-mtree.
        search = directory
        if name == "steamrt4":
            search = links
            (links / "libvulkan.so.1").symlink_to(path)
        require((search / "libvulkan.so.1").samefile(path), "SONAME")
        result = sp.run(
            [
                "qemu-aarch64",
                runtime / "ld-linux-aarch64.so.1",
                "--inhibit-cache",
                "--library-path",
                f"{search}:{runtime}",
                base / "discover",
            ],
            env={
                "PATH": "/usr/bin:/bin",
                "HOME": str(base),
                "XDG_DATA_DIRS": str(host / "usr/share"),
                "VK_LOADER_DEBUG": "layer,info",
            },
            input=b"A",
            capture_output=True,
            timeout=30,
            check=True,
        )
        owner, held = result.stdout.decode().splitlines()
        require(owner.split()[:2] == ["OWNER", seat.identity(path)], "symbol")
        require(held == "HELD 1", "enumeration")
        trace = Trace(0)
        for line in result.stderr.decode(errors="replace").splitlines():
            trace.feed(line)
        require(str(host / seat.MANIFEST) in trace.manifests, "discovery")
        print(name, "symbol and discovery matched; listed", held[-1])


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            main(Path(tmp))
    except Exception:  # noqa: BLE001 - suppress all launcher material
        raise SystemExit("public loader control failed") from None
