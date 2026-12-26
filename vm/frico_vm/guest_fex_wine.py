# SPDX-License-Identifier: MIT
"""Optional diskless Win32 console proof, entirely inside an AArch64 VM."""

from __future__ import annotations

import argparse
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import stat
import struct
import subprocess
import tarfile
import tempfile
import time
from typing import IO

from . import guest_fex as f
from . import guest_fex_vulkan as v
from .guest_compose import directory, regular_at, stamp
from .guest_gamescope import (
    Initrd,
    SmokeError,
    qemu_command,
    require,
    safe_member,
    sha256,
    trusted_tool,
)
from .manifest import sha256_file
from .runner import _decompress_gzip_kernel, _terminate_process_group

CONSOLE_LIMIT = 256 << 10
WALL_SECONDS = 300

SOURCE = Path(__file__).resolve().parents[1] / "guest-fex-wine"
WINE = "wine-11.23-1-x86_64.pkg.tar.zst"
SIGNER = b"D2E95FEC015CF1F911AAAB0C3D4C5008BB5C8D29"
WINE_PINS = {
    WINE: (
        81060631,
        "b75cfc69e706f19c2b32dbf85cd72c1e1ac1035d591a050601e4833e31b713ee",
    ),
    WINE + ".sig": (
        119,
        "0d109c0b2391faed9b9b8bf009fec5579fed9a2f5361af0fa370ea84cff2f330",
    ),
}
UNIX = frozenset(
    [
        "wine",
        "wine-preloader",
        "ntdll.so",
        "win32u.so",
        "crypt32.so",
        "dnsapi.so",
        "dwrite.so",
        "localspl.so",
        "mountmgr.so",
        "msv1_0.so",
        "netapi32.so",
        "nsiproxy.so",
        "secur32.so",
        "winspool.so",
        "ws2_32.so",
    ]
)
GNU = {
    "ld-linux-x86-64.so.2": "2dcb0d5e2c3809af1b4dc9ed311d67d6d6541ace2519b36434797d2f20c14cb5",
    "libc.so.6": "79e49ff45c40ad03f95b220a70eb80acf61f04b230711f8a94cec2db0dfe7b13",
    "libm.so.6": "c4ffbff821afaa0fdf871390db8b4e7dfed32a3f35b4fb5f66855009476971e8",
    "libresolv.so.2": "24d28958e4747427be51efe2b9e72724f09cfa032727efe1d8d3387ed30b80e7",
    "libgcc_s.so.1": "e618cb9c90c2eb3a1dad1cfea5b6c1eebcf2e799ad805976f4ae47bdd61c716a",
}


def authenticate(fd: int, src: Path) -> None:
    for name in f.PINS:
        f.snapshot(fd, name, src)
    f.publisher(src)
    f.verify_arch(src)
    for name in (v.GCC, v.GCC + ".sig"):
        v.copy(fd, src, name, *v.EXTRA[name])
    for name, (size, digest) in WINE_PINS.items():
        with regular_at(fd, name, failure="wine_input") as stream:
            before = stamp(stream)
            require(
                before[2] == size and os.fstat(stream.fileno()).st_nlink == 1,
                "wine_size",
            )
            with (src / name).open("xb") as out:
                left = size
                while left:
                    block = stream.read(min(left, 1 << 20))
                    require(block, "wine_short")
                    out.write(block)
                    left -= len(block)
            require(
                before == stamp(stream) and sha256_file(src / name) == (size, digest),
                "wine_pin",
            )
    for package, signer in ((WINE, SIGNER), (v.GCC, f.ARCH_SIGNER)):
        status = f.tool(
            "gpgv",
            "--homedir",
            str(src),
            "--keyring",
            str(src / "arch.gpg"),
            "--status-fd",
            "1",
            str(src / (package + ".sig")),
            str(src / package),
        )
        require(
            [
                line.split()[2]
                for line in status.splitlines()
                if line.startswith(b"[GNUPG:] VALIDSIG ")
            ]
            == [signer],
            "wrong_signer",
        )


class WineStream(io.RawIOBase):
    """This bound applies only to the exact signed 11.23-1 archive."""

    def __init__(self, source: IO[bytes]) -> None:
        super().__init__()
        self.source = source
        self.left = 625213440

    def read(self, size: int = -1) -> bytes:
        require(size >= 0, "wine_unbounded")
        chunk = self.source.read(min(size, self.left + 1))
        self.left -= len(chunk)
        require(self.left >= 0, "wine_overflow")
        return chunk


def selected(name: str) -> bool:
    return (
        name in ("usr/bin/wine", "usr/bin/wineserver")
        or name.startswith("usr/share/wine/")
        or name.removeprefix("usr/lib/wine/x86_64-unix/") in UNIX
        and name.startswith("usr/lib/wine/x86_64-unix/")
        or name.startswith(
            ("usr/lib/wine/x86_64-windows/", "usr/lib/wine/i386-windows/")
        )
        and not name.endswith(".a")
    )


def wine(src: Path, archive: Initrd) -> str:
    require(sha256_file(src / WINE) == WINE_PINS[WINE], "wine_archive")
    seen: set[str] = set()
    manifest = hashlib.sha256()
    total = count = largest = 0
    with subprocess.Popen(
        [
            trusted_tool("timeout"),
            "60",
            trusted_tool("zstd"),
            "-qdc",
            "-M32MB",
            "--",
            str(src / WINE),
        ],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    ) as proc:
        assert proc.stdout is not None
        bounded = WineStream(proc.stdout)
        with tarfile.open(fileobj=bounded, mode="r|", bufsize=65536) as tar:
            for entry in tar:
                name = entry.name
                require(
                    len(seen) < 4228
                    and safe_member(name)
                    and name not in seen
                    and 0 <= entry.size <= 31079968,
                    "wine_member",
                )
                seen.add(name)
                largest = max(largest, entry.size)
                if entry.isdir() or not selected(name):
                    continue
                require(entry.isreg() and not entry.issparse(), "wine_type")
                total += entry.size
                count += 1
                require(total <= 412965232 and count <= 1757, "wine_selection")
                stream = tar.extractfile(entry)
                if stream is None:
                    raise SmokeError("missing_wine_member")
                with stream:
                    data = stream.read(entry.size)
                require(len(data) == entry.size, "wine_truncated")
                manifest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
                executable = name.startswith("usr/bin/") or name.endswith(
                    ("/wine", "/wine-preloader")
                )
                archive.file(name, data, 0o755 if executable else 0o644)
        while bounded.read(65536):
            pass
        require(proc.wait(timeout=5) == 0 and bounded.left == 0, "wine_stream")
    require(
        (len(seen), largest, count, total) == (4228, 31079968, 1757, 412965232),
        "wine_inventory",
    )
    require(
        manifest.hexdigest()
        == "2add185cfb230d6a3654348e43eb77c17945dbe377da7772c5be821e47ba8085",
        "wine_member_digest",
    )
    return manifest.hexdigest()


def runtime(src: Path, archive: Initrd) -> str:
    f.runtime(src, archive)
    for package in (f.X86, v.GCC):
        with tarfile.open(
            fileobj=io.BytesIO(f.decompress_zstd(src / package)), mode="r:"
        ) as tar:
            for name, digest in GNU.items():
                if (name == "libgcc_s.so.1") != (package == v.GCC):
                    continue
                data = f.member(tar, "usr/lib/" + name)
                require(sha256(data) == digest, "wrong_gnu_member")
                v.machine(data, 62)
                location = "lib64" if name == "ld-linux-x86-64.so.2" else "usr/lib"
                archive.file(f"rootfs/{location}/{name}", data, 0o755)
    return wine(src, archive)


def pe_identity(data: bytes, headers: bytes) -> None:
    require(64 <= len(data) <= 128 * 1024 and data[:2] == b"MZ", "pe_size")
    offset = struct.unpack_from("<I", data, 60)[0]
    require(
        offset + 94 <= len(data)
        and data[offset : offset + 6] == b"PE\0\0\x64\x86"
        and data[offset + 24 : offset + 26] == b"\x0b\x02"
        and data[offset + 92 : offset + 94] == b"\x03\x00",
        "pe_machine",
    )
    require(
        re.findall(rb"dll name: (\S+)", headers.lower()) == [b"kernel32.dll"],
        "pe_library",
    )
    for name in (b"GetStdHandle", b"ReadFile", b"WriteFile", b"ExitProcess"):
        require(re.search(rb"\b" + name + rb"\b", headers), "pe_import")


def build(src: Path) -> tuple[bytes, bytes]:
    for source in (SOURCE / "init.rs", SOURCE / "console.rs"):
        require(
            source.resolve() == source
            and source.is_file()
            and source.stat().st_nlink == 1,
            "fixture_source",
        )
    rustc = (
        Path(pwd.getpwuid(os.getuid()).pw_dir)
        / ".rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc"
    )
    for name, args, out in (
        (
            "init",
            [
                "--target=aarch64-unknown-linux-musl",
                "-Clinker=rust-lld",
                "-Clinker-flavor=ld.lld",
                "-Crelocation-model=static",
            ],
            "init",
        ),
        ("console", ["--target=x86_64-pc-windows-gnu", "--emit=obj"], "console.o"),
    ):
        subprocess.run(
            [
                str(rustc),
                "--edition=2024",
                "-Zthreads=4",
                "-Cpanic=abort",
                "-O",
                *args,
                str(SOURCE / (name + ".rs")),
                "-o",
                str(src / out),
            ],
            cwd=src,
            env={"PATH": "/usr/bin:/bin", "TMPDIR": str(src)},
            timeout=90,
            check=True,
        )
    exe = src / "probe.exe"
    f.tool(
        "x86_64-w64-mingw32-ld",
        "--subsystem",
        "console",
        "--entry",
        "probe_entry",
        "--no-insert-timestamp",
        "--disable-auto-import",
        "-o",
        str(exe),
        str(src / "console.o"),
        "/usr/x86_64-w64-mingw32/lib/libkernel32.a",
    )
    init, probe = (src / "init").read_bytes(), exe.read_bytes()
    f.elf(init, 183)
    pe_identity(probe, f.tool("x86_64-w64-mingw32-objdump", "-p", str(exe)))
    return init, probe


def expected(challenge: bytes) -> tuple[bytes, int]:
    require(len(challenge) == 16, "challenge")
    state = 0x57494E36
    response = bytearray()
    for byte in challenge:
        x = (state + byte) & 0xFFFFFFFF
        state = ((x << 7 | x >> 25) * 65537) & 0xFFFFFFFF
        response.append(byte ^ ((state >> 16) & 255))
    return bytes(response), 160 + (state & 31)


def evaluate(code: int, log: bytes, challenge: bytes) -> None:
    require(len(log) <= CONSOLE_LIMIT, "console_limit")
    output, exit_code = expected(challenge)
    lines = log.splitlines()
    require(
        code == 0
        and lines
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", lines[-1]),
        "wine_shutdown",
    )
    require(
        [line for line in lines if line.startswith(b"PE:")]
        == [
            b"PE: 7.2.0-pico4 aarch64 4096 wine=ENOEXEC pe=ENOEXEC",
            b"PE: missing-ntdll=loader-refusal",
            b"PE: wineboot=initialized server=drained",
            b"PE: uid=1000 FEX+ntdll.so+probe.exe FEX+wineserver",
            f"PE: output={output.hex()} exit={exit_code}".encode(),
        ],
        "wine_evidence",
    )


def command(guest: Path) -> list[str]:
    args = qemu_command(guest)
    args[args.index("-cpu") + 1] = "cortex-a76"
    args[args.index("-smp") + 1] = "2"
    return args


def capture(guest: Path, evidence: IO[bytes]) -> tuple[int, bytes]:
    # Preserve the exact bounded transcript even on timeout or guest failure.
    deadline = time.monotonic() + WALL_SECONDS
    proc = subprocess.Popen(
        command(guest),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    )
    log = bytearray()
    assert proc.stdout is not None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0 and selector.select(remaining), "guest_timeout")
                left = CONSOLE_LIMIT - len(log)
                chunk = os.read(proc.stdout.fileno(), min(32768, left + 1))
                if not chunk:
                    break
                evidence.write(chunk[:left])
                evidence.flush()
                require(len(chunk) <= left, "console_limit")
                log.extend(chunk)
        return proc.wait(timeout=max(0, deadline - time.monotonic())), bytes(log)
    except subprocess.TimeoutExpired as exc:
        raise SmokeError("guest_timeout") from exc
    finally:
        _terminate_process_group(proc)
        proc.stdout.close()
        require(proc.poll() is not None, "guest_cleanup")


def fresh(wd: int, name: str) -> IO[bytes]:
    return os.fdopen(
        os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=wd
        ),
        "wb",
    )


def prepare(inputs: Path, work: Path, *, execute: bool = False) -> dict[str, str | int]:
    """Authenticate and assemble. Only an explicit opt-in can launch the fixed VM."""
    require(
        inputs.is_absolute() and work.is_absolute() and inputs != work, "private_paths"
    )
    with directory(inputs) as fd, directory(work) as wd:
        for handle in (fd, wd):
            st = os.fstat(handle)
            require(
                st.st_uid == os.getuid() and st.st_mode & 0o077 == 0,
                "private_directory",
            )
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        fcntl.flock(wd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(dir=work.absolute(), prefix="wine-") as tmp:
            src = Path(tmp)
            authenticate(fd, src)
            init, probe = build(src)
            guest = src / "guest"
            guest.mkdir()
            _decompress_gzip_kernel(src / f.IMAGE, guest / "Image")
            require(
                sha256_file(guest / "Image")
                == (
                    142133256,
                    "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc",
                ),
                "kernel",
            )
            with gzip.open(guest / "initrd.gz", "wb", compresslevel=1) as stream:
                archive = Initrd(stream)
                for name in ("proc", "sys", "dev", "rootfs", "run"):
                    archive.put(name, stat.S_IFDIR | 0o755)
                for name in ("tmp", "tmp/home", "tmp/run"):
                    archive.put(name, stat.S_IFDIR | 0o700)
                archive.file("etc/passwd", b"probe:x:1000:1000::/tmp/home:/bin/false\n")
                archive.file("etc/group", b"probe:x:1000:\n")
                archive.file("init", init, 0o755)
                archive.file("probe.exe", probe, 0o755)
                challenge = secrets.token_bytes(16)
                archive.file("challenge", challenge, 0o400)
                digest = runtime(src, archive)
                archive.put("TRAILER!!!", 0)
            report: dict[str, str | int] = {
                "status": "prepared",
                "wine_members": digest,
                "pe_size": len(probe),
                "pe_sha256": sha256(probe),
                "init_sha256": sha256(init),
                "archive_bytes": archive.size,
                "gzip_bytes": (guest / "initrd.gz").stat().st_size,
            }
            if execute:
                require(
                    work.stat().st_ino == os.fstat(wd).st_ino
                    and guest.resolve() == guest
                    and set(guest.iterdir()) == {guest / "Image", guest / "initrd.gz"},
                    "guest_parent",
                )
                report.update(
                    status="attempt",
                    challenge=challenge.hex(),
                    image_sha256=sha256_file(guest / "initrd.gz")[1],
                )
                with fresh(wd, "wine-attempt.json") as record:
                    record.write(json.dumps(report, sort_keys=True).encode())
                with fresh(wd, "wine-console.log") as evidence:
                    code, log = capture(guest, evidence)
                report.update(
                    qemu_exit=code, console_sha256=sha256(log), console_bytes=len(log)
                )
                with fresh(wd, "wine-exit.json") as record:
                    record.write(json.dumps(report, sort_keys=True).encode())
                evaluate(code, log, challenge)
                response, status = expected(challenge)
                report.update(status="passed", output=response.hex(), exit=status)
            return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--inputs-dir", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument(
        "--run-guest", action="store_true", help="Boot the fixed isolated guest once."
    )
    args = parser.parse_args()
    try:
        report = prepare(args.inputs_dir, args.work_dir, execute=args.run_guest)
    except (
        OSError,
        f.ComposeError,
        f.RunnerError,
        SmokeError,
        tarfile.TarError,
        subprocess.SubprocessError,
        KeyError,
    ) as exc:
        reason = str(exc) if isinstance(exc, SmokeError) else "input_or_fixture_error"
        print(json.dumps({"status": "failed", "reason": reason}))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
