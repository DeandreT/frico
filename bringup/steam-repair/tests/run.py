# SPDX-License-Identifier: MIT
"""Offline QEMU regression. Run in a private input directory under admission."""

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess as sp
import tarfile
import tempfile
from typing import IO

Members = list[tuple[str, str, str | None]]

HERE = Path(__file__).resolve().parent
KVER = "6.12.117+deb13-arm64"
ARCHIVE = "/usr/lib/steam/steam.tar.zst"
PINS = {
    ARCHIVE: "c81b576cf6fef747099363a68644fe048b044da465f4ded3ecabd913fc79f148",
    "/usr/share/deckard/steam-health-check": "fe33a1cf64ac1de1010cc0d97009b0be66478feb12dfb2d6c9f27f3818f59278",
    "/usr/share/deckard/steamvr-health-check": "38605aba6c167f33622e8c2449188321065bf13d68c6502da6beb63fd14ac13b",
    "/usr/share/deckard/select_steam.sh": "366640a91bc5595d8deec051d3516d03e22059e3b9c5e84bb0f86faeda705a35",
    "/usr/share/deckard/select_steamvr.sh": "ca863e124b5ebafffc22d43d86d28e95c3cd865d6253e9ed0f5db7dcf52f4370",
}


def digest(stream: IO[bytes]) -> str:
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(block)
    return h.hexdigest()


def manifest(archive: Path, *, ordering: bool = False) -> tuple[Members, int]:
    for path, pin in (
        (archive, PINS[ARCHIVE]),
        (
            Path("rootfs-A"),
            "668da2b1d32e9b779a1ee27ed570961ceaaf83a5dfeadd8129b62603223c319d",
        ),
        (
            Path("busybox"),
            "7d93682be37cf6ed46699f6fff546b80bf133cf8ec342c2d04bc23387f78bc34"
            if ordering
            else "18008a39f338e00e3229aea605c5f1fed9363b8f20fcd039f76862a1857236b1",
        ),
        (
            Path(f"kernel/boot/vmlinuz-{KVER}"),
            "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65",
        ),
    ):
        with path.open("rb") as f:
            assert digest(f) == pin
    members: Members = []
    target = None
    with sp.Popen(["zstd", "-dcq", archive], stdout=sp.PIPE) as z:
        assert z.stdout is not None
        with tarfile.open(fileobj=z.stdout, mode="r|", bufsize=262144) as tar:
            for m in tar:
                name = m.name.removeprefix("./")
                if name in ("", "."):
                    continue
                assert not name.startswith("/") and ".." not in Path(name).parts
                if m.isfile():
                    if m.size > 200_000_000 and target is None:
                        target = len(members)
                    stream = tar.extractfile(m)
                    assert stream is not None
                    members.append((name, "file", digest(stream)))
                elif m.isdir():
                    members.append((name, "dir", None))
                elif m.issym():
                    members.append((name, "link", m.linkname))
                else:
                    assert m.islnk()
                    members.append((name, "hard", m.linkname.removeprefix("./")))
        while z.stdout.read(262144):
            pass
    assert z.returncode == 0 and target is not None and len(members) == 14471
    return members, target


ADAPTED = {
    "break-replay": "seed",
    "recover": "break-replay",
    "admit": "recover",
    "blocked": "break-replay",
    "clean-repair": "seed",
    "lost-marker": "seed",
}


def ramdisk(
    d: Path, phase: str, members: Members, target: int, overlay: Path | None = None
) -> None:
    for name in ("dev", "proc", "sys", "run", "base", "root"):
        (d / name).mkdir()
    shutil.copy("busybox", d)
    for name in ("guest.py", "init", "repair-test.service"):
        shutil.copy(HERE / name, d)
    (d / "init").chmod(0o755)
    pins = PINS.copy()
    if overlay:
        layer = d / "layer"
        shutil.copytree(overlay, layer, symlinks=True)
        if phase == "ordering":
            shutil.copy(HERE / "ordering.py", d / "guest.py")
            (d / "ordering").touch()
            for name in ("usr/lib/systemd/user", "etc/systemd/user"):
                shutil.copytree(
                    Path("session") / name,
                    layer / name,
                    symlinks=True,
                    dirs_exist_ok=True,
                )
            early = "frico-steam-pending.service"
            link = layer / "usr/lib/systemd/user/gamescope-session.target.wants" / early
            assert link.readlink() == Path("..") / early
        board = layer / "usr/share/pico4/openvrpaths.vrpath"
        board.parent.mkdir(parents=True)
        shutil.copy("openvrpaths.vrpath", board)
        for path in layer.rglob("*"):
            if path.is_symlink():
                if phase != "ordering":
                    raise ValueError("unexpected link in repair overlay")
                continue
            if path.is_dir():
                path.chmod(0o755)
            else:
                path.chmod(path.stat().st_mode & 0o111 and 0o755 or 0o644)
                with path.open("rb") as f:
                    pins["/" + str(path.relative_to(layer))] = digest(f)
        assert (
            pins["/usr/libexec/frico/steam-repair"]
            == "3279986d6594096d149b17201078d4ca82fe07279969f427cb0c3619b3894a17"
        )
        assert (
            pins["/usr/share/pico4/openvrpaths.vrpath"]
            == "93975c1d0aadb1c988c8b85c15ec7b3df3e4319f232058ab12b1fe0409aab945"
        )
        if phase in ("admit", "blocked"):
            (d / "noexec").touch()
            shutil.copy(HERE / "fixture.conf", d)
    (d / "manifest").write_text(json.dumps([phase, members, target, pins]))
    mods = {}
    for driver in [
        "virtio_pci",
        "virtio_blk",
        "btrfs",
        "ext4",
        "overlay",
        "autofs4",
        "binfmt_misc",
    ]:
        lines = sp.check_output(
            [
                "modprobe",
                "-C",
                "/dev/null",
                "-d",
                Path("kernel/usr").resolve(),
                "-S",
                KVER,
                "--show-depends",
                driver,
            ],
            text=True,
        )
        for line in lines.splitlines():
            if line.startswith("insmod "):
                mods[Path(line.split()[1])] = None
    with (d / "order").open("w") as order:
        for i, p in enumerate(mods):
            (d / f"{i}.ko").write_bytes(lzma.decompress(p.read_bytes()))
            print(f"/{i}.ko", file=order)
    with (d / "boot.cpio").open("xb") as out:
        sp.run(
            ["cpio", "-o", "-H", "newc", "--owner=0:0"],
            cwd=d,
            input="".join(
                str(p.relative_to(d)) + "\n"
                for p in d.rglob("*")
                if p.name != "boot.cpio"
            ).encode(),
            stdout=out,
            check=True,
        )


def boot(phase: str, members: Members, target: int, overlay: Path | None) -> None:
    disk = Path(phase + ".img")
    assert not disk.exists() and not disk.is_symlink()
    if phase in ("seed", "ordering"):
        sp.run(
            ["mkfs.ext4", "-q", "-m", "0", "-L", "REPAIR725", disk, "6G"], check=True
        )
    else:
        base = "interrupt" if phase in ("missing", "resume") else "seed"
        source = Path(ADAPTED.get(phase, base) + ".img")
        assert source.stat().st_mode & 0o222 == 0
        sp.run(["cp", "--reflink=always", source, disk], check=True)
        disk.chmod(0o600)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        d = Path(tmp)
        ramdisk(d, phase, members, target, overlay)
        cmd = [
            "timeout",
            "-k",
            "5",
            "1400",
            "qemu-system-aarch64",
            "-machine",
            "virt,gic-version=3",
            "-cpu",
            "max,cntfrq=19200000",
            "-accel",
            "tcg,thread=multi",
            "-smp",
            "3",
            "-m",
            "3072",
            "-no-user-config",
            "-nodefaults",
            "-no-reboot",
            "-monitor",
            "none",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-nic",
            "none",
            "-kernel",
            f"kernel/boot/vmlinuz-{KVER}",
            "-initrd",
            d / "boot.cpio",
            "-append",
            (
                "console=ttyAMA0 panic=-1 fstab=no systemd.gpt_auto=no systemd.log_color=no "
                "systemd.unit=repair-test.service systemd.mask=serial-getty@ttyAMA0.service"
            ),
            "-drive",
            "if=none,id=os,file=rootfs-A,format=raw,readonly=on",
            "-device",
            "virtio-blk-pci,drive=os",
            "-drive",
            f"if=none,id=home,file={disk},format=raw",
            "-device",
            "virtio-blk-pci,drive=home",
        ]
        done = False
        with sp.Popen(cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT) as vm:
            assert vm.stdout is not None
            for raw in vm.stdout:
                line = raw.decode(errors="replace").strip()
                if phase == "ordering" and "ORDER " in line:
                    print(line[:300], flush=True)
                    done |= line == "ORDER done"
                elif "REPAIR725 " in line:
                    print(line.split("REPAIR725 ", 1)[1], flush=True)
                    done |= f'["done","{phase}"]' in line
                elif any(
                    x in line
                    for x in (
                        "Failed",
                        "user-runtime-dir",
                        "user@1000",
                        "failed",
                        "denied",
                        "Error",
                        "panic",
                        "guest.py",
                        "AssertionError",
                        "init:",
                        "reboot:",
                    )
                ):
                    print(line[:180], flush=True)
        assert vm.returncode == 0 and done
    sp.run(["e2fsck", "-fn", disk], check=True)
    disk.chmod(0o400)


if __name__ == "__main__":
    os.umask(0o077)
    assert __debug__ and os.getuid() != 0
    assert Path.cwd().stat().st_mode & 0o077 == 0
    parser = argparse.ArgumentParser()
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("phases", nargs="+")
    args = parser.parse_args()
    phases = args.phases
    ordering = phases == ["ordering"] and args.overlay is not None
    assert ordering or set(phases) <= (
        set(ADAPTED)
        if args.overlay
        else {
            "seed",
            "interrupt",
            "resume",
            "missing",
            "complete",
        }
    )
    data = manifest(args.archive, ordering=ordering)
    for phase in phases:
        boot(phase, *data, args.overlay)
