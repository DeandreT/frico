# SPDX-License-Identifier: MIT
"""QEMU user-mode controls only. No pressure-vessel or guest mount claims."""

import argparse
from pathlib import Path
import subprocess as sp
import tempfile

from displayless import LOADER
from evidence import LIB, Trace, require
import seat


def main(links: Path, observe: bool = False) -> None:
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
        home = base
        if observe:
            home = links / name
            home.mkdir()
        command = [
            "qemu-aarch64",
            runtime / "ld-linux-aarch64.so.1",
            "--inhibit-cache",
            "--library-path",
            f"{search}:{runtime}",
            base / ("discover-observe" if observe else "discover"),
        ]
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "XDG_DATA_DIRS": str(host / "usr/share"),
            "VK_LOADER_DEBUG": "layer,info",
        }
        result = sp.run(
            command,
            env=env,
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
        if observe:
            expected = f"LOADER alias=other owner=1 file={name} rx={name}\n".encode()
            record = home / "loader.observation"
            require(record.read_bytes() == expected, "functional observation")
            record.unlink()
            # A mapping STOP withholds the acknowledgment. The observation
            # must already be complete, and EOF must still fail the child.
            refused = sp.run(
                command,
                env=env,
                input=b"",
                capture_output=True,
                timeout=30,
                check=False,
            )
            require(
                refused.returncode == 1
                and refused.stdout.endswith(b"\nHELD 1\n")
                and record.read_bytes() == expected,
                "unacknowledged observation",
            )
        print(name, "symbol and discovery matched; listed", held[-1])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--observe", action="store_true")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            main(Path(tmp), args.observe)
    except Exception:  # noqa: BLE001 - suppress all launcher material
        raise SystemExit("public loader control failed") from None
