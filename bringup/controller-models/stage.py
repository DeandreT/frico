# SPDX-License-Identifier: MIT
"""Produce a private Monado controller overlay from a PICO OS 5.13.8 full OTA."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import IO
import zipfile

# overpressure/phoenix 169450331e82f1b1ace576a5bbea493fa1e5df18:
# tooling/stock/firmware.json (builds.*.check.system), tooling/controllers/*.py.
SYSTEMS = {
    "b10102": (  # 5.13.8-global-seko
        5_704_593_408,
        "238d943cf790dfe19b1e0d7faa4eec6bd08ba9f64d58a4d56e6562744a2bc3da",
    ),
    "b10113": (  # 5.13.8-global-sek
        5_704_597_504,
        "8d9b7c9a90c87fcb5a06c6e0d23c16c4e2159faf7ae7c7c6c621402c9fc69ee8",
    ),
}
TOOLS = {
    "ledmodel": (
        "439bc85bbcf78b9c595008062ebef86be59107330195c7a854268ecbab5c8c99",
        "libpico_controller_tracking.pxr.so",
        "led-models.json",
    ),
    "leverarm": (
        "928bfb6f1496022665a5e001b8efac0a84d1c2d2dffacbafe9520e8cecf0a76a",
        "libpico_controller_tracking.client.so",
        "lever-arm.json",
    ),
    "aimgrip": (
        "282d3ad0983d044846dcbdf55a8508be110f4abb67b2b126d818adaef2f21c6b",
        "libpvrtrackingservice.so",
        "aim-to-grip.json",
    ),
}
DEST = Path("usr/share/qcom/pico4/calibration/controllers")


def reconstruct(plan: bytes, data: IO[bytes], image: IO[bytes], size: int) -> None:
    """Scatter full-OTA new blocks into a fresh zero-filled sparse image."""
    lines = plan.splitlines()
    if len(lines) < 5 or lines[0] != b"4" or lines[2:4] != [b"0", b"0"]:
        raise ValueError("expected a full v4 transfer list")
    image.truncate(0)
    image.truncate(size)
    blocks = 0
    for line in lines[4:]:
        op, ranges = line.split()
        count, *ends = map(int, ranges.split(b","))
        if op not in (b"new", b"zero", b"erase") or count != len(ends) or count % 2:
            raise ValueError("unsupported transfer")
        for start, end in zip(ends[::2], ends[1::2], strict=True):
            if not 0 <= start < end <= size // 4096:
                raise ValueError("invalid block range")
            if op == b"erase":
                continue
            blocks += end - start
            if blocks > size // 4096:
                raise ValueError("excessive transfer")
            if op == b"new":
                image.seek(start * 4096)
                remaining = (end - start) * 4096
                while remaining:
                    chunk = data.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise ValueError("short system stream")
                    image.write(chunk)
                    remaining -= len(chunk)
    if blocks != int(lines[1]) or data.read(1):
        raise ValueError("system stream length mismatch")


def verify_system(image: Path, build: str) -> None:
    size, digest = SYSTEMS[build]
    with image.open("rb") as stream:
        if (
            os.fstat(stream.fileno()).st_size != size
            or hashlib.file_digest(stream, "sha256").hexdigest() != digest
        ):
            raise ValueError(f"system image differs from {build}")


def extract(ota: Path, phoenix: Path, work: Path, build: str) -> None:
    tools = work / "controllers"
    tools.mkdir()
    (tools / "__init__.py").touch()
    for name, (digest, _, _) in TOOLS.items():
        source = (phoenix / "tooling/controllers" / f"{name}.py").read_bytes()
        if hashlib.sha256(source).hexdigest() != digest:
            raise ValueError("unexpected Phoenix tooling revision")
        (tools / f"{name}.py").write_bytes(source)
    image = work / "system.img"
    with zipfile.ZipFile(ota) as archive:
        if archive.getinfo("system.transfer.list").file_size > 1024 * 1024:
            raise ValueError("oversized transfer list")
        plan = archive.read("system.transfer.list")
    with (
        subprocess.Popen(
            ["/usr/bin/unzip", "-p", ota, "system.new.dat.br"], stdout=subprocess.PIPE
        ) as compressed,
        subprocess.Popen(
            ["/usr/bin/brotli", "-dc"], stdin=compressed.stdout, stdout=subprocess.PIPE
        ) as raw,
        image.open("xb") as out,
    ):
        assert compressed.stdout and raw.stdout
        compressed.stdout.close()
        reconstruct(plan, raw.stdout, out, SYSTEMS[build][0])
    if raw.returncode or compressed.returncode:
        raise ValueError("failed to decode system image")
    verify_system(image, build)
    for name, (_, library, filename) in TOOLS.items():
        with (work / library).open("xb") as output:
            subprocess.run(
                [
                    "/usr/bin/bwrap",
                    "--unshare-all",
                    "--die-with-parent",
                    "--clearenv",
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--symlink",
                    "usr/lib",
                    "/lib",
                    "--symlink",
                    "usr/lib",
                    "/lib64",
                    "--ro-bind",
                    image,
                    "/system.img",
                    "--",
                    "/usr/bin/debugfs",
                    "-R",
                    f"cat /system/lib64/{library}",
                    "/system.img",
                ],
                stdout=output,
                check=True,
            )
        subprocess.run(
            [
                sys.executable,
                "-EBsS",
                "-m",
                f"controllers.{name}",
                library,
                Path("overlay") / DEST / filename,
            ],
            cwd=work,
            check=True,
            stderr=subprocess.DEVNULL,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ota", type=Path, required=True)
    parser.add_argument("--phoenix", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--expected-component-set",
        choices=tuple(SYSTEMS),
        default="b10113",
        help="verify the reconstructed system for this build (default: b10113)",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    output: Path = args.output
    os.umask(0o077)
    if (
        not output.is_absolute()
        or os.path.lexists(output)
        or output.resolve() != output
    ):
        parser.error("use a new absolute private output path without aliases")
    if Path(__file__).resolve().parents[2] in output.parents:
        parser.error("keep extracted data outside the checkout")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        extract(
            args.ota.resolve(strict=True),
            args.phoenix,
            work,
            args.expected_component_set,
        )
        output.mkdir()
        (work / "overlay/usr").rename(output / "usr")


if __name__ == "__main__":
    main()
