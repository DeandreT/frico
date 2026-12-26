# SPDX-License-Identifier: MIT
"""Install and return synthetic boot bytes on a disposable ARM64 guest disk."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from installer import package, plan, sha
from restore import restore_plan
from wire_guest import HELLO, REPLY, exchange

M = 1 << 20
ROLES = ("boot", "recovery", "dtbo", "vbmeta", "userdata")


def exercise(work: Path, kernel: Path, init: Path, bundle: Path) -> None:
    disk = work / "disk.raw"
    images = work / "images"
    images.mkdir()
    with disk.open("xb") as f:
        f.truncate(7 * M)
    args = ["sgdisk"]
    geometry = bytearray()
    records = {}
    for i, role in enumerate(ROLES, 1):
        args.extend(["-n", f"{i}:{i * 2048}:+1M", "-c", f"{i}:{role}"])
        geometry.extend(f"sda {i} {i * 2048} 2048 {role}\n".encode())
    subprocess.run([*args, disk], check=True, stdout=subprocess.DEVNULL)
    with disk.open("r+b") as f:
        for i, role in enumerate(ROLES, 1):
            data = b"ANDROID!" + bytes([i]) * (M - 8) if i == 1 else bytes([i]) * M
            f.seek(i * M)
            f.write(data)
            if role != "userdata":
                (images / f"{role}.img").write_bytes(data)
                records[role] = {"bytes": M, "sha256": sha(data).hex()}
    manifest = json.dumps(records, indent=2).encode()
    (images / "geometry.txt").write_bytes(geometry)
    (images / "installed.json").write_bytes(manifest)
    pin = sha(manifest).hex()
    identity = os.urandom(16)
    state = bytearray(4096)
    state[1080:1082] = b"\x53\xef"
    state[1128:1144] = identity
    (work / "state.ext4").write_bytes(state)
    (work / "state.spec").write_text(identity.hex() + "\n" + "0" * 64 + "\n")
    paired = b"ANDROID!" + b"F" * (8192 - 8)
    (work / "boot.img").write_bytes(paired)

    def session(
        directory: Path,
        command: list[str],
        expected: bytes,
        role: str,
        reject: bool = False,
    ) -> str:
        (work / "init.gz").write_bytes((directory / "initramfs.gz").read_bytes())
        digest = sha((directory / "install.plan").read_bytes())
        sent, reply, code, out, err = exchange(work, kernel, command, reject=reject)
        if disk.read_bytes() != expected or not reply.startswith(HELLO + digest):
            raise RuntimeError("unexpected disk or plan")
        if reject:
            if not code or out or sent != 65 or reply[REPLY:] != b"FAILED: Other\n":
                raise RuntimeError("expected preflight refusal")
        elif (
            code
            or out != f"Verified on target: {role} {digest.hex()}\n".encode()
            or reply[REPLY + 32 :] != b"ACKED\n"
        ):
            raise RuntimeError(f"missing verified receipt: {err!r}")
        return digest.hex()

    original = disk.read_bytes()
    staged = original[: 5 * M] + state + original[5 * M + len(state) :]
    installed = staged[:M] + paired + staged[M + len(paired) :]
    receipt = ""
    for name, expected, flag in (
        ("userdata", staged, "--erase-userdata"),
        ("boot", installed, "--replace-boot"),
    ):
        directory = work / name
        path = work / ("boot.img" if name == "boot" else "state.ext4")
        package(
            bundle,
            init,
            directory,
            plan(path, name == "boot", bytes(geometry), identity),
        )
        receipt = session(
            directory,
            [
                str(Path(__file__).with_name("installer.py")),
                "feed",
                "--installer",
                str(directory),
                "--media",
                str(work),
                flag,
            ],
            expected,
            name,
        )
        print(f"verified {name} and guards", flush=True)

    def rejected() -> None:
        try:
            restore_plan(images, pin, work, receipt)
        except (ValueError, FileNotFoundError):
            return
        raise RuntimeError("accepted unrelated capture")

    for file, bad in [
        ("installed.json", b"{}"),
        ("boot.img", paired),
        ("boot.img", b"Z" * M),
        ("geometry.txt", bytes(geometry).replace(b" boot", b" other")),
        ("geometry.txt", bytes(geometry).replace(b"dtbo", b"recovery")),
        ("recovery.img", b"X" * M),
        ("dtbo.img", b""),
        ("vbmeta.img", None),
    ]:
        path = images / file
        saved = path.read_bytes()
        if bad is None:
            path.unlink()
        else:
            path.write_bytes(bad)
        rejected()
        path.write_bytes(saved)
    (work / "boot.img").write_bytes(paired[:-1] + b"X")
    rejected()
    (work / "boot.img").write_bytes(paired)
    print("refused incomplete, changed and unrelated inputs", flush=True)
    directory = work / "return"
    tool = str(Path(__file__).with_name("restore.py"))
    common = [
        "--images",
        str(images),
        "--capture-sha256",
        pin,
        "--media",
        str(work),
        "--boot-receipt",
        receipt,
        "--installer",
        str(directory),
    ]
    subprocess.run(
        [
            sys.executable,
            "-B",
            tool,
            "prepare",
            *common,
            "--bundle",
            bundle,
            "--init",
            init,
        ],
        check=True,
    )
    command = [tool, "feed", *common]
    for offset in (M + 48, 2 * M - 1, 2 * M, 3 * M, 4 * M, 5 * M + 1128):
        changed = bytearray(installed)
        changed[offset] ^= 1
        disk.write_bytes(changed)
        session(directory, command, bytes(changed), "boot", True)
        print(f"refused changed byte {offset}; disk unchanged", flush=True)
    disk.write_bytes(installed)
    session(directory, command, staged, "boot")
    print(
        "verified full original boot including padding; staged userdata and entire remaining disk unchanged",
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("work", "kernel", "init", "bundle"):
        parser.add_argument("--" + option, type=Path, required=True)
    a = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=a.work) as temporary:
        exercise(Path(temporary), a.kernel, a.init, a.bundle)
