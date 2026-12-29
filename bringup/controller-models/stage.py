# SPDX-License-Identifier: MIT
"""Produce a private Monado controller overlay from a PICO OS 5.13.8 full OTA."""

import argparse
import hashlib
import json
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
RENDER = Path("usr/share/steamvr-monado/resources/rendermodels")
CONVERTER = "5cb909313ef60c243f88e8f4944010faebe659bf3684841180a2ea987c5ab75d"
STOCK = "/system/pre_resource/data/misc/user/controller/Neo3Phx"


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


def dump(image: Path, source: str, dest: Path) -> None:
    with dest.open("xb") as output:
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
                f"cat {source}",
                "/system.img",
            ],
            stdout=output,
            check=True,
        )
        # debugfs can exit successfully on a missing path.
        if not output.tell():
            raise ValueError("missing stock controller input")


def verify_render(root: Path) -> None:
    """Check both driver locators and the converter's local dependency graph."""
    names = {"pico4_controller_left", "pico4_controller_right"}
    if {p.name for p in root.iterdir()} != names:
        raise ValueError("expected both PICO controller directories")
    for name in names:
        folder = root / name
        if folder.is_symlink() or any(
            not p.is_file() or p.is_symlink() or not p.stat().st_size
            for p in folder.iterdir()
        ):
            raise ValueError("expected local render files")
        components = json.loads((folder / f"{name}.json").read_bytes())["components"]
        for group in (
            ("aim", "openxr_aim", "tip"),
            ("grip", "openxr_grip", "handgrip"),
        ):
            pose = components[group[0]]["component_local"]
            if any(components[key]["component_local"] != pose for key in group):
                raise ValueError("inconsistent pose components")
        if (
            components["body"]["filename"] not in (f"{name}.obj", f"{name}_body.obj")
            or components["status"]["filename"] != f"{name}_status.obj"
        ):
            raise ValueError("incorrect body or status component")
        # Animated components use _body.obj; the whole model still serves
        # callers loading the unqualified hand directly.
        objects = {v["filename"] for v in components.values() if "filename" in v}
        objects.add(f"{name}.obj")
        if objects != {p.name for p in folder.glob("*.obj")}:
            raise ValueError("missing or unexpected component mesh")
        for obj in objects:
            lines = (folder / obj).read_text().splitlines()
            if (
                f"mtllib {name}.mtl" not in lines
                or f"usemtl {name}" not in lines
                or not any(line.startswith("f ") for line in lines)
            ):
                raise ValueError("missing mesh faces or material")
        material = (folder / f"{name}.mtl").read_text().splitlines()
        if f"newmtl {name}" not in material or f"map_Kd {name}.png" not in material:
            raise ValueError("missing controller texture reference")
        if not (folder / f"{name}.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("missing controller texture")


def render_models(work: Path, phoenix: Path) -> None:
    source = (phoenix / "tooling/controllers/controllermodel.py").read_bytes()
    if hashlib.sha256(source).hexdigest() != CONVERTER:
        raise ValueError("unexpected Phoenix render converter")
    (work / "controllers/controllermodel.py").write_bytes(source)
    stock = work / "Neo3Phx"
    stock.mkdir()
    for filename in ("60.obj", "61.obj", "60_idle.png", "61_idle.png"):
        dump(work / "system.img", f"{STOCK}/{filename}", stock / filename)
    calibration = work / "overlay" / DEST
    target = work / "render" / RENDER
    subprocess.run(
        [
            sys.executable,
            "-EBsS",
            "-m",
            "controllers.controllermodel",
            stock,
            target,
            "--aim-to-grip",
            calibration / "aim-to-grip.json",
            "--check",
            calibration / "led-models.json",
            calibration / "lever-arm.json",
        ],
        cwd=work,
        check=True,
    )
    verify_render(target)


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
        dump(image, f"/system/lib64/{library}", work / library)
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
        "--render-output",
        type=Path,
        help="new private sibling overlay for b10102 SteamVR models",
    )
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
    render: Path | None = args.render_output
    if render is not None and (
        args.expected_component_set != "b10102"
        or render.parent != output.parent
        or render == output
        or os.path.lexists(render)
    ):
        parser.error("use a separate new sibling directory and select b10102")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        extract(
            args.ota.resolve(strict=True),
            args.phoenix,
            work,
            args.expected_component_set,
        )
        if render is not None:
            render_models(work, args.phoenix)
        (work / "overlay").rename(output)
        if render is not None:
            (work / "render").rename(render)


if __name__ == "__main__":
    main()
