# SPDX-License-Identifier: MIT
"""Offline guest transport. Supply only trusted, private, pre-staged inputs."""

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
RELEASE = "6.12.117+deb13-arm64"
PICO = "77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a"
FIXTURE = "238192365ff172041fca1edee75612438bef648947ed47a9e55fa816215532e8"
ACTION_FIXTURE = "fb442973c3c97fa4ac9a7a4aaa781231fd0a18252d0fb0bafdabb0451f6a606a"


def modules(
    kernel: Path, dest: Path, steamrt: bool = False, pico: bool = False
) -> None:
    ordered: dict[Path, None] = {}
    names = ["nvme", "btrfs", "overlay", "virtio_pci"]
    if not pico:
        names.append("virtio_gpu")
    if steamrt:
        names.extend(["virtio_blk", "ext4"])
    for name in names:
        deps = subprocess.check_output(
            [
                "modprobe",
                "-C",
                "/dev/null",
                "-d",
                str(kernel / "usr"),
                "-S",
                RELEASE,
                "--show-depends",
                name,
            ],
            text=True,
        )
        for line in deps.splitlines():
            if line.startswith("insmod "):
                ordered[Path(line.split()[1])] = None
    for index, path in enumerate(ordered):
        data = path.read_bytes()
        if path.suffix == ".xz":
            data = lzma.decompress(data)
        (dest / f"{index:03d}.ko").write_bytes(data)


def add_haptics(tree: Path) -> None:
    """Extend only the temporary copies of the explicit PICO bindings."""
    manifest = tree / "pico_game_actions.json"
    binding = tree / "pico_game_bindings.json"
    actions = json.loads(manifest.read_text())
    bindings = json.loads(binding.read_text())
    actions["actions"].extend(
        {"name": f"/actions/test/out/{name}", "type": "vibration"}
        for name in ("pulse", "unbound")
    )
    bindings["bindings"]["/actions/test"]["haptics"] = [
        {
            "path": f"/user/hand/{side}/output/haptic",
            "output": "/actions/test/out/pulse",
        }
        for side in ("left", "right")
    ]
    manifest.write_text(json.dumps(actions))
    binding.write_text(json.dumps(bindings))
    (tree / "pico-haptics").touch()


def initramfs(
    inputs: Path,
    temp: Path,
    server: bool,
    direct: str | None = None,
    steamrt: bool = False,
    actions: bool = False,
    pico: bool = False,
    haptics: bool = False,
    cache_arm: str | None = None,
) -> Path:
    if haptics and not pico:
        raise ValueError("Inert haptics require the synthetic PICO guest")
    tree = temp / "tree"
    tree.mkdir()
    for path in ("dev", "proc", "sys", "base", "guest", "modules", "bin"):
        (tree / path).mkdir()
    modules(inputs / "kernel", tree / "modules", steamrt or bool(cache_arm), pico)
    if cache_arm:
        expected = (temp / "expected").read_text()
        (tree / "cache-arm").write_text(f"{cache_arm} {expected}\n")
        for name in ("frame_cache_guest.py", "frame_cache_session.sh"):
            shutil.copyfile(HERE / name, tree / name)
    (tree / "epoch").write_text(str(int(time.time())))
    (tree / "frico-virt-initrd").touch()
    selection = direct in ("pico-selection", "pico-trace")
    for source, target in (
        (inputs / "busybox", "bin/busybox"),
        (HERE / "frame_kms_init.sh", "init"),
    ):
        shutil.copyfile(source, tree / target)
        (tree / target).chmod(0o755)
    if not pico:
        shutil.copyfile(inputs / "lvp.json", tree / "lvp.json")
        (tree / "lvp.json").chmod(0o644)
        shutil.copytree(inputs / "extra", tree / "extra", symlinks=True)
    if direct and not selection:
        shutil.copyfile(inputs / "direct", tree / "direct")
        (tree / "direct").chmod(0o755)
        (tree / direct).touch()
        if direct == "multi-client":
            return archive_tree(temp, tree)
    for source, target in (
        (inputs / "reap", "reap"),
        (HERE / "frame_kms_session.sh", "session"),
    ):
        shutil.copyfile(source, tree / target)
        (tree / target).chmod(0o755)
    if not selection:
        probe = HERE / "steamrt_openvr.sh" if steamrt else inputs / "probe"
        shutil.copyfile(probe, tree / "probe")
        (tree / "probe").chmod(0o755)
    shutil.copytree(inputs / "board", tree / "board", symlinks=True)
    if actions and not steamrt:
        raise ValueError("Action fixture requires SteamRT server-only mode")
    plugin = tree / "board/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
    if pico and (not steamrt or not server or direct or actions):
        raise ValueError("PICO requires its own SteamRT server-only mode")
    expected = PICO if pico or selection else ACTION_FIXTURE if actions else FIXTURE
    if (
        plugin.resolve() != plugin
        or hashlib.sha256(plugin.read_bytes()).hexdigest() != expected
    ):
        raise ValueError("Expected the private guest's pinned driver")
    if server:
        (tree / "server-only").touch()
    if steamrt:
        (tree / "steamrt").touch()
    if pico:
        for name in ("pico_game_actions.json", "pico_game_bindings.json"):
            shutil.copyfile(HERE / name, tree / name)
            (tree / name).chmod(0o644)
    if haptics:
        add_haptics(tree)
    if actions:
        for name in ("wmr_actions.json", "wmr_bindings.json"):
            shutil.copyfile(HERE / name, tree / name)
            (tree / name).chmod(0o644)
    if selection:
        if direct == "pico-trace":
            (tree / "trace-display").touch()
            if (inputs / "board/run/vrreq").is_file():
                helper = tree / "board/run/requirements.py"
                if helper.parent.is_symlink() or helper.is_symlink() or helper.exists():
                    raise ValueError("Expected a fresh requirements helper path")
                shutil.copyfile(HERE / "frame_requirements.py", helper)
                helper.chmod(0o644)
            shutil.copyfile(HERE / "frame_bootstrap.py", tree / "bootstrap.py")
            (tree / "bootstrap.py").chmod(0o644)
        shutil.copyfile(HERE / "frame_selection.py", tree / "selection.py")
        (tree / "selection.py").chmod(0o644)
        if not (tree / "board/run/sensors.so").is_file():
            raise ValueError("Missing guest sensor transport")
    return archive_tree(temp, tree)


def archive_tree(temp: Path, tree: Path) -> Path:
    archive = temp / "initrd"
    paths = b"".join(os.fsencode(p.relative_to(tree)) + b"\0" for p in tree.rglob("*"))
    with archive.open("xb") as out:
        subprocess.run(
            ["cpio", "-0", "-o", "-H", "newc", "--owner=0:0"],
            input=paths,
            cwd=tree,
            stdout=out,
            check=True,
        )
    return archive


def scanout(temp: Path, color: str) -> None:
    image = temp / "solid.ppm"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(temp / "qmp"))
        with sock.makefile("rb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise ValueError("Missing QMP greeting")
            for request in (
                {"execute": "qmp_capabilities"},
                {"execute": "screendump", "arguments": {"filename": str(image)}},
            ):
                sock.sendall(json.dumps(request).encode() + b"\n")
                reply = json.loads(stream.readline())
                while "event" in reply:
                    reply = json.loads(stream.readline())
                if "return" not in reply:
                    raise ValueError("QMP capture failed")
    height = 720 if color.startswith("tiles") else 800
    with image.open("rb") as stream:
        if (
            stream.readline() != b"P6\n"
            or stream.readline().split() != [b"1280", str(height).encode()]
            or stream.readline() != b"255\n"
        ):
            raise ValueError("Unexpected scanout dimensions or format")
        data = stream.read()
    image.unlink()
    if color.startswith("tiles"):
        phase = int(color[-1])
        palette = (b"\0\0\xff", b"\0\xff\0", b"\xff\0\0")
        expected = b"".join(
            b"".join(palette[(x + y + phase) % 3] * 80 for x in range(16)) * 45
            for y in range(16)
        )
    else:
        expected = {"red": b"\xff\0\0", "blue": b"\0\0\xff"}[color] * (1280 * 800)
    if data != expected:
        raise ValueError(f"Unexpected {color} scanout")
    print(f"Virtual-1: 1280x{height} {color} confirmed", flush=True)


def check_selection(lines: list[bytes]) -> None:
    """Process outcomes are independent of display selection and guest shutdown."""
    for prefix in (b"FRAME-STARTUP", b"FRAME-SHUTDOWN", b"FRAME finish"):
        records = [line for line in lines if line.startswith(prefix)]
        if prefix == b"FRAME-SHUTDOWN" and not records:
            # No stop command is sent when vrserver has already exited.
            continue
        if records != [prefix + b" 0"]:
            raise SystemExit(
                f"Missing or failed {prefix.decode()}; inspect private serial log"
            )
    # waitid reports CLD_EXITED (1) for normal exits. A signal is not an exit code.
    for line in lines:
        if line.startswith(b"FRAME-REAP") and line not in (
            b"FRAME-REAP vrserver code=1 status=0",
            b"FRAME-REAP vrcompositor code=1 status=0",
        ):
            raise SystemExit("Abnormal VR child exit; inspect private serial log")
    if b"FRAME-SELECTION-END" not in lines:
        raise SystemExit("Incomplete selection trial; inspect private serial log")


def one_worker(marker: Path, *, first: bool) -> bool:
    if not os.path.lexists(marker):
        return False
    if (
        not first
        or marker.is_symlink()
        or not marker.is_file()
        or marker.stat().st_size
    ):
        raise ValueError("Expected empty regular frame-one-worker with first image")
    return True


def worker_verified(lines: list[bytes]) -> bool:
    records = [line for line in lines if line.startswith(b"FRAME-LVP ")]
    return records == [b"FRAME-LVP vrcompositor LP_NUM_THREADS=1"]


def codegen_mode(run: Path, eligible: bool) -> str | None:
    marker = run / "frame-codegen"
    if not os.path.lexists(marker):
        return None
    if (
        not eligible
        or marker.is_symlink()
        or not marker.is_file()
        or os.path.lexists(run / "frame-cache")
        or marker.read_bytes() not in (b"default\n", b"nopt\n")
    ):
        raise ValueError("Expected an isolated two-worker cold codegen arm")
    return marker.read_text().strip()


class CacheTrialFailure(RuntimeError):
    """A completed transport with an independent failed trial verdict."""


def boot(
    inputs: Path,
    temp: Path,
    server: bool,
    log: Path,
    direct: str | None = None,
    steamrt: bool = False,
    actions: bool = False,
    pico: bool = False,
    haptics: bool = False,
    cache_arm: str | None = None,
) -> None:
    disk = inputs / "rootfs-A"
    if not disk.is_file() or "," in str(inputs):
        raise ValueError("Use a regular Frame Btrfs image and simple private path")
    if steamrt and (not server or direct or not (inputs / "home.ext4").is_file()):
        raise ValueError("SteamRT needs a disposable server-only home image")
    prestop = direct == "pico-trace" and (inputs / "board/run/frame-prestop").exists()
    late = direct == "pico-trace" and (inputs / "board/run/frame-late").exists()
    first = direct == "pico-trace" and (inputs / "board/run/frame-first").exists()
    single = one_worker(inputs / "board/run/frame-one-worker", first=first)
    probe = inputs / "board/run/vrreq"
    requirements = direct == "pico-trace" and probe.is_file()
    codegen = codegen_mode(
        inputs / "board/run",
        first
        and not (single or requirements or server or steamrt or pico or cache_arm),
    )
    matched = False
    if requirements and (
        not first or probe.is_symlink() or not probe.stat().st_mode & 1
    ):
        raise ValueError("Use a guest-executable vrreq with the first-image trace")
    if first and not late:
        raise ValueError("First-image trace requires late observation")
    if late and not prestop:
        raise ValueError("Late observation requires pre-stop mode")
    if cache_arm and (
        cache_arm not in ("cold", "warm", "once", "twice")
        or not first
        or single
        or requirements
        or server
        or steamrt
        or pico
        or "," in str(temp)
    ):
        raise ValueError("Cache comparison requires the two-worker first-image fixture")
    archive = initramfs(
        inputs, temp, server, direct, steamrt, actions, pico, haptics, cache_arm
    )
    cmd = [
        "qemu-system-aarch64",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        "cortex-a76,cntfrq=19200000"
        if pico or direct in ("pico-selection", "pico-trace", "multi-client")
        else "cortex-a76"
        if steamrt
        else "max",
        "-accel",
        "tcg,thread=multi",
        "-smp",
        "4",
        "-m",
        "6144",
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-kernel",
        str(inputs / "kernel/boot" / f"vmlinuz-{RELEASE}"),
        "-initrd",
        str(archive),
        "-append",
        "console=ttyAMA0 loglevel=4 panic=1 rdinit=/init",
        "-drive",
        f"file={disk},if=none,format=raw,id=stock,readonly=on",
        "-device",
        "nvme,drive=stock,serial=stock",
        "-qmp",
        "unix:qmp,server=on,wait=off",
    ]
    if direct == "pico-trace":
        cmd.extend(["-device", "virtio-gpu-pci,xres=4320,yres=2160,edid=off"])
    elif direct == "pico-selection":
        cmd.extend(["-device", "virtio-gpu-pci,xres=4320,yres=2160"])
    elif direct == "multi-client":
        cmd.extend(["-device", "virtio-gpu-pci,xres=1280,yres=720,edid=off"])
    elif not pico:
        cmd.extend(
            ["-device", f"virtio-gpu-pci,xres=1280,yres={720 if direct else 800}"]
        )
    if steamrt:
        cmd.extend(
            [
                "-drive",
                f"file={inputs}/home.ext4,if=none,format=raw,id=home,snapshot=on",
                "-device",
                "virtio-blk-pci,drive=home",
            ]
        )
    if cache_arm:
        image = temp.parent / "cache.ext4"
        cmd.extend(
            [
                "-drive",
                f"file={image},if=none,format=raw,id=cache",
                "-device",
                "virtio-blk-pci,drive=cache",
            ]
        )
    colors = [] if server else ["red", "blue"]
    if direct in ("pico-selection", "pico-trace"):
        colors = []
    elif direct:
        colors = ["tiles0", "tiles1", "tiles2"]
    with (
        log.open("xb", buffering=0) as out,
        subprocess.Popen(
            ["timeout", "-k", "5", "1020" if steamrt else "380", *cmd],
            cwd=temp,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={"PATH": "/usr/bin", "HOME": str(temp), "TMPDIR": str(temp)},
        ) as child,
    ):
        assert child.stdout
        try:
            for raw in child.stdout:
                out.write(raw)
                if colors and raw.strip() == f"FRAME-SCANOUT {colors[0]}".encode():
                    scanout(temp, colors.pop(0))
            status = child.wait()
            if cache_arm or codegen:
                print(cache_arm or codegen, "transport exit:", status)
            incomplete = status or colors
            if incomplete and not late:
                raise RuntimeError("Incomplete guest boot or scanout")
        finally:
            if child.poll() is None:
                child.terminate()
    lines = log.read_bytes().splitlines()
    if cache_arm and not incomplete:
        (temp / "transport-complete").touch()
    if direct in ("pico-selection", "pico-trace"):
        if direct == "pico-trace":
            import runpy

            trace = runpy.run_path(str(HERE / "frame_trace.py"))
            if requirements:
                report = runpy.run_path(str(HERE / "frame_requirements.py"))["report"]
                matched = report(lines)
            if late:
                verified = not single or worker_verified(lines)
                if single:
                    setting = "verified" if verified else "unverified"
                    print("One-worker compositor setting:", setting)
                if incomplete:
                    print("Incomplete guest boot; diagnostic evidence only")
                if codegen:
                    verified = trace["codegen_verified"](lines, codegen)
                try:
                    trace["report_late"](lines, first=first)
                except trace["FailedTrial"] as exc:
                    if cache_arm and not incomplete:
                        raise CacheTrialFailure(str(exc)) from exc
                    raise
                if not verified:
                    if codegen:
                        raise RuntimeError("Unverified MCJIT optimization level")
                    raise RuntimeError("Unverified one-worker compositor setting")
                if incomplete:
                    raise RuntimeError("Incomplete guest boot")
            else:
                trace["report"](lines)
            if prestop and not late:
                trace["check_prestop"](lines)
        try:
            check_selection(lines)
        except SystemExit as exc:
            if cache_arm:
                raise CacheTrialFailure(str(exc)) from exc
            raise
        if requirements and not matched:
            raise RuntimeError("Post-startup requirements incomplete")
        print(
            "Clean process exit; inspect display selection and presentation separately"
        )
        return
    expected = b"FRAME-SERVER-CONTROL-PASS" if server else b"FRAME-LAUNCH-RETURNED"
    if direct and b"DIRECT released" not in lines:
        raise SystemExit("Incomplete Vulkan display test")
    if (
        direct == "multi-client"
        and b"NESTED master available after release" not in lines
    ):
        raise SystemExit("Incomplete nested client check")
    if direct in ("direct-only", "multi-client"):
        if b"FRAME finish 0" not in lines:
            raise SystemExit("Guest shutdown failed")
        print("Direct display passed")
        return
    if expected not in lines or b"FRAME finish 0" not in lines:
        raise SystemExit("Guest check failed; inspect private serial log")
    if actions and b"FRAME-ACTIONS-PASS" not in lines:
        raise SystemExit("Missing translated action evidence")
    if pico and b"FRAME-PICO-ACTIONS-PASS" not in lines:
        raise SystemExit("Missing translated PICO action evidence")
    if haptics and b"FRAME-PICO-HAPTICS-PASS" not in lines:
        raise SystemExit("Missing inert station callback evidence")
    print(
        "Server-only control passed"
        if server
        else "Check compositor connection and presentation separately"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("log", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--server-only", action="store_true")
    modes.add_argument("--steamrt-openvr", action="store_true")
    modes.add_argument("--steamrt-actions", action="store_true")
    modes.add_argument("--steamrt-pico", action="store_true")
    modes.add_argument("--steamrt-pico-haptics", action="store_true")
    modes.add_argument(
        "--direct",
        choices=[
            "direct-only",
            "direct-compositor",
            "pico-selection",
            "pico-trace",
            "multi-client",
        ],
    )
    args = parser.parse_args()
    pico = args.steamrt_pico or args.steamrt_pico_haptics
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=args.log.resolve().parent) as work:
        boot(
            args.inputs.resolve(),
            Path(work),
            args.server_only or args.steamrt_openvr or args.steamrt_actions or pico,
            args.log,
            args.direct,
            args.steamrt_openvr or args.steamrt_actions or pico,
            args.steamrt_actions,
            pico,
            args.steamrt_pico_haptics,
        )
