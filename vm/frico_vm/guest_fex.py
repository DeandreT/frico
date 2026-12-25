# SPDX-License-Identifier: MIT
"""Offline Linux FEX smoke test. No arbitrary executables or command options."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import struct
import subprocess
import tarfile
import tempfile

from .guest_compose import ComposeError, directory, regular_at
from .guest_gamescope import (
    Initrd,
    SmokeError,
    decompress_zstd,
    qemu_command,
    require,
    run_bounded,
    sha256,
    trusted_tool,
)
from .manifest import sha256_file
from .runner import RunnerError, _decompress_gzip_kernel

SOURCE = Path(__file__).resolve().parents[1] / "guest-fex"
KEY = "EDB98BFE8A2310DC9C4A376E76DBFEBEA206F5AC"
DEB = "fex-emu-armv8.2_2612.1-1~n_arm64.deb"
IMAGE = "phoenix-7.2-15-Image.gz"
GLIBC = "glibc-2.42+r33+gde1fe81f4714-1-aarch64.pkg.tar.zst"
GCC = "gcc-libs-15.2.1+r301+gf24307422d1d-1-aarch64.pkg.tar.zst"
X86 = "glibc-2.44+r95+ga19add984c22-1-x86_64.pkg.tar.zst"
ARCH_SIGNER = b"05C7775A9E8B977407FE08E69D4C5AA15426DA0A"
INTERP = "/lib64/ld-linux-x86-64.so.2"
PINS: dict[str, tuple[int, str]] = {
    "key.asc": (
        1683,
        "af35d79af4460e1dbaf912b51a6f21ecdc90645b6d389ebf9ed530ae791c8e7e",
    ),
    "InRelease": (
        24084,
        "a086ed1977f92792bbc235691c614026fdc8637e46a4545b272ecf1d5ad9ef7b",
    ),
    "Packages.gz": (
        2416,
        "8c4011245467708ad71136e7c4b796bfddec974cf58d0842b9fcd719a166d78f",
    ),
    DEB: (3388994, "4a6a4e15100163a17bf3f4b48d858b71112ff427540eb134465d195ab830c588"),
    IMAGE: (
        28859216,
        "d6dd40013764f7bc4cbc510d892ce82aacc3ccad9a75fdb41df4c7925c80dc89",
    ),
    GLIBC: (
        13572740,
        "dd012b1d2c833b0ff5788956f3bf67ec648b103db26ceba8b8a1eabc9c9392dc",
    ),
    GCC: (46381708, "98743a0e313c7d6c010cc0264d424c1a057f32901f13e5fc20e80f792716b511"),
    X86: (10888667, "be03bd0d30cc6acd155a542bb4f8cf42f095903598ebacf683b0af939df5743e"),
    X86 + ".sig": (
        215,
        "3e4b0a42d7b4e6e37f7fbb0bd73a726a945a546f67b41b31139a7454a78a6d2b",
    ),
}
TOOLS = {
    "FEX": "5893ce10b9c0ef3cb5eed08ad6066fa329df4c70624c248435a7ec6e9edabfac",
    "FEXServer": "19037cb0e98f26db4870cb0bb8304465ca3bc307e93b56d0432f3c4194238ed1",
}


def snapshot(fd: int, name: str, dst: Path) -> None:
    size, digest = PINS[name]
    with regular_at(fd, name, failure="input_type") as f:
        st = os.fstat(f.fileno())
        require(st.st_nlink == 1 and st.st_size == size, "input_metadata")
        data = f.read(size + 1)
    require(len(data) == size and sha256(data) == digest, "input_pin")
    with (dst / name).open("xb") as out:
        out.write(data)


def tool(name: str, *args: str) -> bytes:
    code, data = run_bounded(
        [trusted_tool(name), *args], timeout=15, limit=4 << 20, label=name
    )
    require(code == 0, f"{name}_failed")
    return data


def publisher(src: Path) -> None:
    keyring = str(src / "key.gpg")
    tool(
        "gpg",
        "--no-options",
        "--batch",
        "--homedir",
        str(src),
        "--dearmor",
        "-o",
        keyring,
        str(src / "key.asc"),
    )
    status = tool(
        "gpgv",
        "--homedir",
        str(src),
        "--keyring",
        keyring,
        "--status-fd",
        "1",
        str(src / "InRelease"),
    )
    valid = [
        s.split()[2] for s in status.splitlines() if s.startswith(b"[GNUPG:] VALIDSIG ")
    ]
    require(valid == [KEY.encode()], "signer")
    text = (src / "InRelease").read_text()
    section = text.split("\nSHA256:\n", 1)[1].split("\n-----", 1)[0]
    size, h = PINS["Packages.gz"]
    require(
        "Origin: LP-PPA-fex-emu-fex\n" in text
        and "Codename: noble\n" in text
        and [h, str(size), "main/binary-arm64/Packages.gz"]
        in [s.split() for s in section.splitlines()],
        "release",
    )
    records = gzip.decompress((src / "Packages.gz").read_bytes()).decode().split("\n\n")
    size, h = PINS[DEB]
    fields = {
        "Package: fex-emu-armv8.2",
        "Architecture: arm64",
        "Version: 2612.1-1~n",
        f"Filename: pool/main/f/fex-emu-armv8.2/{DEB}",
        f"Size: {size}",
        f"SHA256: {h}",
    }
    require(
        sum(fields.issubset(r.splitlines()) for r in records) == 1, "package_record"
    )


def verify_arch(src: Path) -> None:
    ring = str(src / "arch.gpg")
    tool(
        "gpg",
        "--no-options",
        "--batch",
        "--homedir",
        str(src),
        "--dearmor",
        "-o",
        ring,
        "/usr/share/pacman/keyrings/archlinux.gpg",
    )
    status = tool(
        "gpgv",
        "--homedir",
        str(src),
        "--keyring",
        ring,
        "--status-fd",
        "1",
        str(src / (X86 + ".sig")),
        str(src / X86),
    )
    valid = [
        s.split()[2] for s in status.splitlines() if s.startswith(b"[GNUPG:] VALIDSIG ")
    ]
    require(valid == [ARCH_SIGNER], "arch_signer")


def member(tar: tarfile.TarFile, name: str) -> bytes:
    entry = tar.getmember(name)
    require(entry.isfile() and 0 < entry.size <= 24 << 20, "member")
    stream = tar.extractfile(entry)
    if stream is None:
        raise SmokeError("missing_member")
    with stream:
        data = stream.read()
    require(len(data) == entry.size, "short_member")
    return data


def elf(data: bytes, machine: int, loader: bytes | None = None) -> None:
    require(data[:7] == b"\x7fELF\x02\x01\x01" and len(data) >= 64, "elf")
    kind, arch = struct.unpack_from("<HH", data, 16)
    require(
        arch == machine and (kind == 2 if loader is None else kind in (2, 3)),
        "elf_identity",
    )
    start = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(size == 56 and count and start + count * size <= len(data), "elf_headers")
    paths = []
    for offset in range(start, start + count * size, size):
        tag, _, pos, _, _, length = struct.unpack_from("<IIQQQQ", data, offset)
        if tag == 3:
            paths.append(data[pos : pos + length])
        if tag == 2:
            require(loader is not None, "dynamic_workload")
    require(paths == ([] if loader is None else [loader + b"\0"]), "elf_loader")


def check_imports(info: bytes) -> None:
    require(
        re.findall(rb"\(NEEDED\).*?\[(.*?)\]", info) == [b"libc.so.6"]
        and re.search(rb"\bUND\s+div@GLIBC_2\.2\.5\b", info),
        "dynamic_import",
    )


def dynamic(src: Path, initrd: Initrd) -> None:
    with tarfile.open(fileobj=io.BytesIO(decompress_zstd(src / X86)), mode="r:") as tar:
        for name, digest in (
            (
                "ld-linux-x86-64.so.2",
                "2dcb0d5e2c3809af1b4dc9ed311d67d6d6541ace2519b36434797d2f20c14cb5",
            ),
            (
                "libc.so.6",
                "79e49ff45c40ad03f95b220a70eb80acf61f04b230711f8a94cec2db0dfe7b13",
            ),
        ):
            data = member(tar, "usr/lib/" + name)
            require(sha256(data) == digest, "x86_member")
            initrd.file("rootfs/lib64/" + name, data, 0o755)
            if name == "libc.so.6":
                (src / name).write_bytes(data)
    obj = str(src / "dynamic.o")
    exe = src / "dynamic"
    tool("as", "--64", "--defsym", "DYNAMIC=1", "-o", obj, str(SOURCE / "workload.S"))
    tool(
        "mold",
        "-m",
        "elf_x86_64",
        "--dynamic-linker",
        INTERP,
        "-rpath",
        "/lib64",
        "-o",
        str(exe),
        obj,
        str(src / "libc.so.6"),
    )
    program = exe.read_bytes()
    elf(program, 62, INTERP.encode())
    check_imports(tool("readelf", "-W", "-d", "--dyn-syms", str(exe)))
    initrd.file("dynamic", program, 0o755)


def runtime(src: Path, initrd: Initrd) -> None:
    payload = src / "data.tar.zst"
    payload.write_bytes(tool("ar", "p", str(src / DEB), "data.tar.zst"))
    with tarfile.open(fileobj=io.BytesIO(decompress_zstd(payload)), mode="r:") as tar:
        for name, digest in TOOLS.items():
            data = member(tar, "./usr/bin/" + name)
            require(sha256(data) == digest, "fex_member")
            elf(data, 183, b"/lib/ld-linux-aarch64.so.1")
            initrd.file("usr/bin/" + name, data, 0o755)
        notice = "usr/share/doc/fex-emu-armv8.2/copyright"
        initrd.file(notice, member(tar, "./" + notice))
    for pkg, names in (
        (GLIBC, ("ld-linux-aarch64.so.1", "libc.so.6", "libm.so.6")),
        (GCC, ("libstdc++.so.6.0.34", "libgcc_s.so.1")),
    ):
        with tarfile.open(
            fileobj=io.BytesIO(decompress_zstd(src / pkg)), mode="r:"
        ) as tar:
            for name in names:
                data = member(tar, "usr/lib/" + name)
                initrd.file("usr/lib/" + name, data, 0o755)
    initrd.link("usr/lib/libstdc++.so.6", "libstdc++.so.6.0.34")
    initrd.link("lib", "usr/lib")


def build(src: Path) -> tuple[bytes, bytes]:
    # Fixed guest sources only. No shell, package manager, build script or host execution.
    rustc = (
        Path(pwd.getpwuid(os.getuid()).pw_dir)
        / ".rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc"
    )
    subprocess.run(
        [
            str(rustc),
            "--edition=2024",
            "--target=aarch64-unknown-linux-musl",
            "-Zthreads=4",
            "-Clinker=rust-lld",
            "-Clinker-flavor=ld.lld",
            "-Crelocation-model=static",
            "-Cpanic=abort",
            "-O",
            str(SOURCE / "init.rs"),
            "-o",
            str(src / "init"),
        ],
        cwd=src,
        env={"PATH": "/usr/bin:/bin", "TMPDIR": str(src)},
        check=True,
        timeout=90,
    )
    tool("as", "--64", "-o", str(src / "work.o"), str(SOURCE / "workload.S"))
    tool(
        "mold",
        "-static",
        "-m",
        "elf_x86_64",
        "-o",
        str(src / "workload"),
        str(src / "work.o"),
    )
    init = (src / "init").read_bytes()
    work = (src / "workload").read_bytes()
    elf(init, 183)
    elf(work, 62)
    return init, work


def expected(challenge: bytes) -> tuple[bytes, int]:
    lanes: list[int] = list(struct.unpack("<4I", challenge))
    acc = lanes[0]
    mask = 0xFFFFFFFF
    for _ in range(31):
        v = (acc * 1664525 + 1013904223) & mask
        acc = ((v << 7) & mask) | (v >> 25)
        added = [(i + acc) & mask for i in lanes]
        lanes = [a ^ ((b << 5) & mask) for a, b in zip(added, added[1:] + added[:1])]
    return struct.pack("<4I", *lanes), 64 + (lanes[0] & 31)


def dynamic_expected(challenge: bytes) -> bytes:
    numerator = int.from_bytes(challenge[:4], "little") & 0x7FFFFFFF
    return expected((numerator // 37).to_bytes(4, "little") + challenge[4:])[0]


def evaluate(code: int, log: bytes, challenge: bytes) -> dict[str, str | int]:
    lines = log.splitlines()
    evidence = [line for line in lines if line.startswith(b"FEX:")]
    require(
        code == 0
        and len(evidence) == 5
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", lines[-1]),
        "shutdown_or_guest",
    )
    hw = re.fullmatch(
        rb"FEX: aarch64 7\.2\.0-pico4 page=4096 hwcap=([0-9a-f]+)", evidence[0]
    )
    if not hw or int(hw[1], 16) & 0x102 != 0x102:
        raise SmokeError("guest_identity")
    require(evidence[1] == b"FEX: direct=ENOEXEC loader_removed=ENOENT", "controls")
    output, status = expected(challenge)
    require(
        evidence[2] == f"FEX: output={output.hex()} exit={status}".encode(),
        "calculation",
    )
    dynamic_output = dynamic_expected(challenge)
    require(
        evidence[3] == b"FEX: dynamic=ENOEXEC no_interp=248 no_libc=127",
        "dynamic_controls",
    )
    require(
        evidence[4] == f"FEX: dynamic_output={dynamic_output.hex()} exit=0".encode(),
        "dynamic_calculation",
    )
    return {
        "dynamic_result": dynamic_output.hex(),
        "dynamic_exit": 0,
        "dynamic_direct": "ENOEXEC",
        "missing_x86_interpreter": 248,
        "missing_x86_libc": 127,
        "challenge": challenge.hex(),
        "result": output.hex(),
        "exit": status,
        "hwcap": hw[1].decode(),
        "cpu": "cortex-a76",
        "kernel": "7.2.0-pico4",
        "arch": "aarch64",
        "fex": "armv8.2 2612.1-1~n",
        "direct_exec": "ENOEXEC",
        "missing_loader": "ENOENT",
        "shutdown": "poweroff",
        "page_size": 4096,
    }


def command(guest: Path) -> list[str]:
    args = qemu_command(guest)
    for flag, value in (("-cpu", "cortex-a76"), ("-smp", "2"), ("-m", "1024")):
        args[args.index(flag) + 1] = value
    return args


def smoke(inputs: Path, work: Path) -> dict[str, str | int]:
    with directory(inputs) as fd, directory(work) as wd:
        st = os.fstat(wd)
        require(st.st_uid == os.getuid() and st.st_mode & 0o077 == 0, "private_work")
        with tempfile.TemporaryDirectory(
            dir=work.absolute(), prefix="frico-fex-"
        ) as tmp:
            src = Path(tmp)
            for name in PINS:
                snapshot(fd, name, src)
            publisher(src)
            verify_arch(src)
            init, workload = build(src)
            guest = src / "guest"
            guest.mkdir()
            _decompress_gzip_kernel(src / IMAGE, guest / "Image")
            require(
                sha256_file(guest / "Image")
                == (
                    142133256,
                    "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc",
                ),
                "kernel",
            )
            challenge = secrets.token_bytes(16)
            with gzip.open(guest / "initrd.gz", "wb", compresslevel=1) as stream:
                archive = Initrd(stream)
                for name in ("proc", "sys", "dev", "rootfs", "run", "tmp"):
                    archive.put(name, stat.S_IFDIR | 0o755)
                archive.put("tmp/run", stat.S_IFDIR | 0o700)
                archive.file("etc/passwd", b"probe:x:1000:1000::/tmp:/bin/false\n")
                archive.file("init", init, 0o755)
                archive.file("workload", workload, 0o755)
                archive.file("challenge", challenge, 0o400)
                runtime(src, archive)
                dynamic(src, archive)
                archive.put("TRAILER!!!", 0)
            code, log = run_bounded(
                command(guest), timeout=90, limit=256 << 10, label="guest"
            )
            return evaluate(code, log, challenge)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    opts = parser.parse_args()
    try:
        result = smoke(opts.inputs_dir, opts.work_dir)
    except (
        SmokeError,
        ComposeError,
        RunnerError,
        OSError,
        subprocess.SubprocessError,
    ) as exc:
        print(str(exc) if isinstance(exc, SmokeError) else "fixture_error")
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
