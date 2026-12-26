# SPDX-License-Identifier: MIT
"""Fixed offscreen Win32 Vulkan proof. Assembly is offline by default."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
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
import stat
import struct
import subprocess
import tarfile
import tempfile
import zlib

from . import _wine_vulkan_archive as inventory
from . import _wine_vulkan_clock as clock
from . import _wine_vulkan_elf as elf
from . import _wine_vulkan_inputs as inputs_check
from . import guest_fex as f
from . import guest_fex_vulkan as v
from . import guest_fex_wine as w
from .guest_compose import directory, regular_at, stamp
from .guest_gamescope import (
    Initrd,
    SmokeError,
    _ByteReader,
    require,
    safe_member,
    sha256,
    trusted_tool,
)
from .manifest import sha256_file
from .runner import _decompress_gzip_kernel

SOURCE = v.VM / "guest-fex-wine-vulkan"
KERNEL = (142133256, "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc")
COMPILER = "87e5904f5eb6398af6b22eac2802c78934260c48"
BUILD_SOURCES = {
    SOURCE
    / "guard.rs": "3dc72e7c1103f792b8a6e32ac8eff4fa1bfbb29747ea7722e9d07e29616c1131",
    SOURCE
    / "init.rs": "34d5bdd9ccb64a94ca8ea80796e9faf5b097eec85a5a3623b15a4275728721e5",
    SOURCE
    / "root.rs": "b72410c3995e87e7bd321379d98e1a88fe0b9e8beaa232050ef04f622da33966",
    SOURCE
    / "digest.rs": "e542af952285d162ca64c625cda3bfed10c93d15470e53a9a49a8b23efb0bbb0",
    SOURCE
    / "supervise.rs": "f60d63a357d4f1edbf26668e511c4eeb65be0e9a6025a5da55bc40477f7a8e40",
    SOURCE
    / "probe.rs": "1acb5265de40097bfc00eb94a1b2711820f4bae157b7d6a9e3b1387d68709555",
    v.SRC
    / "triangle.vert": "e88a87c814ed52b9c05d2af3598800736bce0f87502589e58f50feb010e33e74",
    v.SRC
    / "color.frag": "8c7ae506e7accf8a1ac96ce64baccf39f1efaa5072e1614bd41df44e46faee3b",
}
WINE_DIGEST = "da1038d27709bae498d7110cacfdd0aefab960490cdf81f3a001e35d017b978d"
BRIDGE = "usr/lib/wine/x86_64-unix/winevulkan.so"
MAPS = b"PE: uid=gid=1000 FEX+Wine+ntdll+probe+vulkan-1+winevulkan+win32u+guest+host+loader+Lavapipe FEX+wineserver"

# The signed Wine inventory pins the x64 v6 API-set namespace and ucrtbase.
# Entries 182 and 186 resolve directly to ucrtbase RVAs 0x5fba0 and 0x74860.
IMPORTS = {
    b"KERNEL32.dll": (
        b"ExitProcess",
        b"GetProcAddress",
        b"GetProcessHeap",
        b"GetStdHandle",
        b"HeapAlloc",
        b"HeapFree",
        b"LoadLibraryW",
        b"ReadFile",
        b"WriteFile",
    ),
    b"api-ms-win-crt-private-l1-1-0.dll": (b"memcpy",),
    b"api-ms-win-crt-string-l1-1-0.dll": (b"strlen",),
}


def pe_identity(pe: bytes, headers: bytes) -> None:
    require(64 <= len(pe) <= 128 * 1024 and pe[:2] == b"MZ", "pe_size")
    start = struct.unpack_from("<I", pe, 60)[0]
    require(
        start + 240 <= len(pe)
        and pe[start : start + 6] == b"PE\0\0\x64\x86"
        and pe[start + 24 : start + 26] == b"\x0b\x02"
        and pe[start + 92 : start + 94] == b"\x03\x00",
        "pe_machine",
    )
    # Reject delay-load imports as well as ordinal-only, duplicate or extra entries.
    require(
        pe[start + 240 : start + 248] == bytes(8) and b"DelayImport" not in headers,
        "pe_delay",
    )
    imports: dict[bytes, tuple[bytes, ...]] = {}
    for block in headers.split(b"\nImport {")[1:]:
        names = re.findall(rb"^  Name: (\S+)$", block, re.MULTILINE)
        symbols = tuple(re.findall(rb"^  Symbol: (\w+) \(\d+\)$", block, re.MULTILINE))
        require(
            len(names) == 1
            and names[0] not in imports
            and len(symbols) == block.count(b"Symbol:"),
            "pe_descriptor",
        )
        imports[names[0]] = symbols
    require(imports == IMPORTS, "pe_imports")


X86_INTERPRETER = "rootfs" + f.INTERP
X86_LIBRARIES = frozenset(
    {
        "libc.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "libstdc++.so.6",
        "libresolv.so.2",
        "libvulkan.so.1",
    }
)


class WineInitrd(Initrd):
    """Use Wine's default search directory, not the Linux probe's /lib64 RPATH."""

    def file(self, name: str, data: bytes, mode: int = 0o644) -> None:
        if name.startswith("rootfs/lib64/") and name != X86_INTERPRETER:
            soname = name.removeprefix("rootfs/lib64/")
            require(soname in X86_LIBRARIES, "unexpected_x86_library")
            name = "rootfs/usr/lib/" + soname
        if name.startswith("rootfs/"):
            v.machine(data, 62)
        super().file(name, data, mode)

    def check_layout(self) -> None:
        staged = {
            name
            for name, mode in self.entries.items()
            if name.startswith("rootfs/") and not stat.S_ISDIR(mode)
        }
        require(
            staged
            == {X86_INTERPRETER, *("rootfs/usr/lib/" + n for n in X86_LIBRARIES)},
            "wine_search_paths",
        )
        for name in (
            v.HOST,
            v.ICD,
            "usr/lib/libvulkan.so.1",
            "usr/lib/libvulkan_lvp.so",
        ):
            require(stat.S_ISREG(self.entries.get(name, 0)), "native_bridge_path")


def authenticate(fd: int, extra: int, src: Path) -> None:
    # The two original ARM runtime archives are never staged in this image.
    for name in f.PINS:
        if name not in (f.GLIBC, f.GCC):
            f.snapshot(fd, name, src)
    f.publisher(src)
    f.verify_arch(src)
    for name, pin in v.EXTRA.items():
        v.copy(fd if name in (v.GCC, v.GCC + ".sig") else extra, src, name, *pin)
    for name, (size, digest) in w.WINE_PINS.items():
        with w.regular_at(fd, name, failure="wine_input") as stream:
            before = w.stamp(stream)
            require(
                before[2] == size and os.fstat(stream.fileno()).st_nlink == 1,
                "wine_size",
            )
            with (src / name).open("xb") as out:
                left = size
                while left:
                    chunk = stream.read(min(left, 1 << 20))
                    require(chunk, "wine_short")
                    out.write(chunk)
                    left -= len(chunk)
            require(
                w.stamp(stream) == before and sha256_file(src / name) == (size, digest),
                "wine_pin",
            )
    for name, signer in (
        (v.GCC, f.ARCH_SIGNER),
        (v.CXX, f.ARCH_SIGNER),
        (w.WINE, w.SIGNER),
    ):
        status = f.tool(
            "gpgv",
            "--homedir",
            str(src),
            "--keyring",
            str(src / "arch.gpg"),
            "--status-fd",
            "1",
            str(src / (name + ".sig")),
            str(src / name),
        )
        require(
            [
                l.split()[2]
                for l in status.splitlines()
                if l.startswith(b"[GNUPG:] VALIDSIG ")
            ]
            == [signer],
            "wrong_signer",
        )


def wine(src: Path, archive: Initrd) -> None:
    require(sha256_file(src / w.WINE) == w.WINE_PINS[w.WINE], "wine_archive")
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
            str(src / w.WINE),
        ],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    ) as proc:
        assert proc.stdout is not None
        stream = w.WineStream(proc.stdout)
        with tarfile.open(fileobj=stream, mode="r|", bufsize=65536) as tar:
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
                if entry.isdir() or not (w.selected(name) or name == BRIDGE):
                    continue
                require(entry.isreg() and not entry.issparse(), "wine_type")
                total += entry.size
                count += 1
                require(total <= 413815128 and count <= 1758, "wine_selection")
                member = tar.extractfile(entry)
                if member is None:
                    raise SmokeError("missing_member")
                with member:
                    data = member.read(entry.size)
                require(len(data) == entry.size, "wine_short")
                if name == BRIDGE:
                    v.machine(data, 62)
                    require(
                        sha256(data)
                        == "9d2241ae60b092e7855a7e3ac8efc19cfda238860220dba001924d4907e93a03",
                        "wine_bridge",
                    )
                manifest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
                executable = name.startswith("usr/bin/") or name.endswith(
                    ("/wine", "/wine-preloader")
                )
                archive.file(name, data, 0o755 if executable else 0o644)
        while stream.read(65536):
            pass
        require(proc.wait(timeout=5) == 0 and not stream.left, "wine_stream")
    require(
        (len(seen), largest, count, total) == (4228, 31079968, 1758, 413815128)
        and manifest.hexdigest() == WINE_DIGEST,
        "wine_inventory",
    )


def build(src: Path) -> tuple[bytes, bytes]:
    rustc = (
        Path(pwd.getpwuid(os.getuid()).pw_dir)
        / ".rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc"
    )
    require(
        rustc.is_absolute() and rustc.resolve() == rustc and rustc.name == "rustc",
        "compiler_path",
    )
    code, version = f.run_bounded(
        [str(rustc), "-Vv"], timeout=10, limit=4096, label="rustc"
    )
    require(
        code == 0
        and f"commit-hash: {COMPILER}".encode() in version.splitlines()
        and b"host: x86_64-unknown-linux-gnu" in version.splitlines(),
        "compiler_version",
    )
    sysroot = rustc.parents[1]
    code, reported = f.run_bounded(
        [str(rustc), "--print", "sysroot"], timeout=10, limit=4096, label="rustc"
    )
    require(code == 0 and reported == os.fsencode(sysroot) + b"\n", "compiler_sysroot")
    for path, digest in BUILD_SOURCES.items():
        require(
            path.resolve() == path
            and path.is_file()
            and path.stat().st_nlink == 1
            and sha256_file(path)[1] == digest,
            "source",
        )

    def compile_for(*args: str) -> None:
        subprocess.run(
            [str(rustc), "-Zthreads=4", "-Cpanic=abort", "-Copt-level=z", *args],
            cwd=src,
            env={"PATH": "/usr/bin:/bin", "TMPDIR": str(src)},
            stdin=subprocess.DEVNULL,
            timeout=120,
            check=True,
        )

    compile_for(
        "--edition=2024",
        "--target=aarch64-unknown-linux-musl",
        "-Clinker=rust-lld",
        "-Clinker-flavor=ld.lld",
        "-Crelocation-model=static",
        "-Ztranslate-remapped-path-to-local-path=no",
        "--sysroot",
        str(sysroot),
        f"--remap-path-prefix={SOURCE}=/frico/vm/guest-fex-wine-vulkan",
        str(SOURCE / "init.rs"),
        "-o",
        "init",
    )
    require(sha256_file(src / "init") == inventory.INIT, "init_identity")
    init = (src / "init").read_bytes()
    with tarfile.open(src / (v.ASH + ".crate"), "r:gz") as tar:
        for entry in tar:
            if entry.name.startswith(v.ASH + "/src/") and entry.name.endswith(".rs"):
                require(safe_member(entry.name), "binding_path")
                path = src / entry.name
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as out:
                    out.write(f.member(tar, entry.name))
    for shader in ("triangle.vert", "color.frag"):
        f.tool(
            "glslc",
            "--target-env=vulkan1.0",
            str(v.SRC / shader),
            "-o",
            str(src / (shader.split(".")[1] + ".spv")),
        )
    (src / "probe.rs").write_bytes((SOURCE / "probe.rs").read_bytes())
    windows = (
        "--edition=2021",
        "--target=x86_64-pc-windows-gnu",
        "-Zlocation-detail=none",
    )
    compile_for(
        *windows,
        "--crate-type=rlib",
        "--cap-lints=allow",
        "--crate-name=ash",
        v.ASH + "/src/lib.rs",
        "-o",
        "libash.rlib",
    )
    compile_for(
        *windows,
        "--extern",
        "ash=libash.rlib",
        "-Clto=fat",
        "-Ccodegen-units=1",
        "-Cstrip=symbols",
        "-Clinker=x86_64-w64-mingw32-gcc",
        "-Clink-arg=-nostartfiles",
        "-Clink-arg=-Wl,--entry,probe_entry,--no-insert-timestamp,--subsystem,console",
        "-lmsvcrt",
        "probe.rs",
        "-o",
        "probe.exe",
    )
    require(sha256_file(src / "probe.exe") == inventory.PE, "probe_identity")
    return init, (src / "probe.exe").read_bytes()


def expected(colors: bytes) -> tuple[bytes, int]:
    require(len(colors) == 8 and colors[:4] != colors[4:], "colors")
    return (colors[4:] * 8 + colors[:4] * 8) * 8, 160 + ((colors[0] ^ colors[7]) & 31)


def evaluate(code: int, log: bytes, colors: bytes) -> None:
    pixels, status = expected(colors)
    lines = log.splitlines()
    require(
        len(log) <= w.CONSOLE_LIMIT
        and code == 0
        and lines
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", lines[-1]),
        "shutdown",
    )
    require(
        [l for l in lines if l.startswith((b"PE:", b"window:"))]
        == [
            b"PE: 7.2.0-pico4 aarch64 4096 wine=ENOEXEC pe=ENOEXEC",
            b"PE: missing-ntdll=loader-refusal",
            b"PE: wineboot=initialized server=drained",
            MAPS,
            f"PE: output={pixels.hex()} exit={status}".encode(),
            b"window: missing-ICD",
            b"PE: missing-ICD refused drained",
            b"window: missing-bridge",
            b"PE: missing-bridge guard=ENOENT exit=43 permit=withheld stdout=0 restored",
            b"window: shutdown",
        ],
        "vulkan_evidence",
    )


class Stock(WineInitrd):
    """Keep the complete stock selection until its ordered identity is known."""

    def __init__(self) -> None:
        super().__init__(io.BytesIO())
        self.data: dict[str, bytes] = {}

    def put(
        self, name: str, mode: int, source: _ByteReader | None = None, size: int = 0
    ) -> None:
        require(safe_member(name) and name not in self.entries, "stock_member")
        parent = str(Path(name).parent)
        if parent != ".":
            if parent not in self.entries:
                self.put(parent, stat.S_IFDIR | 0o755)
            require(stat.S_ISDIR(self.entries[parent]), "stock_parent")
        require(0 <= size <= 256 << 20 and len(self.entries) < 1846, "stock_limit")
        self.size += ((111 + len(name.encode()) + 3) & ~3) + ((size + 3) & ~3)
        require(self.size <= inventory.NEWC, "stock_size")
        data = b"" if source is None else source.read(size + 1)
        require(len(data) == size, "stock_short")
        self.entries[name] = mode
        self.data[name] = data


def pinned(fd: int, name: str, pin: tuple[int, str]) -> bytes:
    with regular_at(fd, name, failure="artifact_type") as stream:
        before = stamp(stream)
        st = os.fstat(stream.fileno())
        require(
            st.st_uid == os.getuid()
            and st.st_nlink == 1
            and before[2] == pin[0]
            and not st.st_mode & 0o022,
            "artifact_metadata",
        )
        data = stream.read(pin[0] + 1)
        require(
            stamp(stream) == before and (len(data), sha256(data)) == pin,
            "artifact_identity",
        )
        return data


def stock(more: int, src: Path, colors: bytes, init: bytes, pe: bytes) -> Stock:
    archive = Stock()
    for name in ("proc", "sys", "dev", "rootfs", "run"):
        archive.put(name, stat.S_IFDIR | 0o755)
    for name in ("tmp", "tmp/home", "tmp/run"):
        archive.put(name, stat.S_IFDIR | 0o700)
    archive.file("etc/passwd", b"probe:x:1000:1000::/tmp/home:/bin/false\n")
    archive.file("etc/group", b"probe:x:1000:\n")
    archive.file("challenge", colors, 0o400)
    v.native(more, src, archive)
    v.stage(src, archive)
    with tarfile.open(
        fileobj=io.BytesIO(f.decompress_zstd(src / f.X86)), mode="r:"
    ) as tar:
        data = f.member(tar, "usr/lib/libresolv.so.2")
        require(sha256(data) == w.GNU["libresolv.so.2"], "libresolv")
        archive.file("rootfs/usr/lib/libresolv.so.2", data, 0o755)
    wine(src, archive)
    archive.check_layout()
    with tarfile.open(src / (v.ASH + ".crate"), "r:gz") as tar:
        archive.file(
            "usr/share/licenses/ash/LICENSE-MIT", f.member(tar, v.ASH + "/LICENSE-MIT")
        )
    archive.file("init", init, 0o755)
    archive.file("probe.exe", pe, 0o755)
    archive.put(inventory.TRAILER, 0)
    require(
        archive.size == inventory.NEWC - inventory.HOST_PIN[0] + inventory.STOCK[0],
        "stock_dimensions",
    )
    return archive


def image(
    guest: Path, archive: Stock, host: bytes, colors: bytes
) -> tuple[int, str, list[inventory.Row]]:
    original = [
        inventory.row(n, m, archive.data[n]) for n, m in archive.entries.items()
    ]
    rows = inventory.select(original, colors, host)
    archive.data[v.HOST] = host
    path = guest / "initrd.gz"
    with gzip.open(path, "xb", compresslevel=1) as stream:
        writer = Initrd(stream)
        for name, mode in archive.entries.items():
            data = archive.data.pop(name)
            writer.put(name, mode, io.BytesIO(data), len(data))
        require(
            writer.size == inventory.NEWC and writer.entries == archive.entries,
            "archive_dimensions",
        )
    size, digest = sha256_file(path)
    require(0 < size <= 256 << 20, "compressed_initrd_size")
    observed: list[inventory.Row] = []

    def checked() -> Iterator[tuple[str, int, bytes]]:
        with path.open("rb") as raw:
            for name, mode, data in inventory.readback(raw, rows):
                observed.append(inventory.row(name, mode, data))
                yield name, mode, data

    elf.verify(guest.parent, checked(), BRIDGE, IMPORTS)
    require(observed == rows, "readback_rows")
    require(sha256_file(path) == (size, digest), "image_changed")
    return size, digest, observed


def evidence(wd: int, name: str, raw: bytes) -> None:
    with w.fresh(wd, name) as record:
        record.write(raw)
        record.flush()
        os.fchmod(record.fileno(), 0o400)
        os.fsync(record.fileno())
    os.fsync(wd)
    require(pinned(wd, name, (len(raw), sha256(raw))) == raw, "sealed_replay")


def _canonical_input(path: Path) -> bool:
    if not path.is_absolute():
        return False
    try:
        resolved = path.resolve()
    except RuntimeError:  # Python 3.11–3.12 report symlink loops here.
        return False
    return resolved == path


def prepare(
    inputs: Path,
    extra: Path,
    artifacts: Path,
    work: Path,
    *,
    corrected_host: bool,
    build_probes: bool = False,
    execute: bool = False,
) -> dict[str, str | int]:
    require(
        corrected_host is True
        and type(execute) is bool
        and type(build_probes) is bool
        and __debug__,
        "explicit_corrected_host",
    )
    paths = (inputs, extra, artifacts, work)
    require(
        len(set(paths)) == 4
        and not any(a in b.parents for a in paths for b in paths)
        and all(_canonical_input(p) for p in paths),
        "paths",
    )
    with (
        directory(inputs) as fd,
        directory(extra) as more,
        directory(artifacts) as art,
        directory(work) as wd,
    ):
        for handle in (fd, more, art, wd):
            st = os.fstat(handle)
            require(
                st.st_uid == os.getuid() and st.st_mode & 0o077 == 0,
                "private_directory",
            )
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not os.listdir(wd), "fresh_work")
        require(
            [
                line.split(":")[0].strip()
                for line in Path("/proc/net/dev").read_text().splitlines()[2:]
            ]
            == ["lo"],
            "offline_namespace",
        )
        evidence(wd, "prepare.once", b"guarded-corrected-host\n")
        with (
            inputs_check.custody(fd, more, art, build_probes),
            tempfile.TemporaryDirectory(dir=work, prefix="vulkan-") as tmp,
        ):
            src = Path(tmp)
            authenticate(fd, more, src)
            host = pinned(art, "libvulkan-host.so", inventory.HOST_PIN)
            elf.check_host(host, src)
            if not build_probes:
                init = pinned(art, "init", inventory.INIT)
                pe = pinned(art, "probe.exe", inventory.PE)
                (src / "probe.exe").write_bytes(pe)
            else:
                init, pe = build(src)
            require((len(pe), sha256(pe)) == inventory.PE, "pe_pin")
            elf.static_init(init)
            pe_identity(
                pe, f.tool("llvm-readobj", "--coff-imports", str(src / "probe.exe"))
            )
            guest = src / "guest"
            guest.mkdir()
            _decompress_gzip_kernel(src / f.IMAGE, guest / "Image")
            require(
                sha256_file(guest / "Image") == KERNEL,
                "kernel",
            )
            colors = secrets.token_bytes(8)
            if colors[:4] == colors[4:]:
                colors = colors[:7] + bytes([colors[7] ^ 1])
            size, digest, rows = image(
                guest, stock(more, src, colors, init, pe), host, colors
            )
            report: dict[str, str | int] = {
                "status": "prepared",
                "archive_bytes": inventory.NEWC,
                "entries": len(rows),
                "challenge": colors.hex(),
                "common": inventory.commitment(rows, colors, corrected=True),
                "host_sha256": sha256(host),
                "guest_sha256": inventory.GUEST,
                "image_sha256": digest,
                "gzip_bytes": size,
                "wine_members": WINE_DIGEST,
                "pe_size": len(pe),
                "pe_sha256": sha256(pe),
                "init_sha256": sha256(init),
            }
            raw = json.dumps(
                {**report, "members": rows}, sort_keys=True, separators=(",", ":")
            ).encode()
            evidence(wd, "readback.json", raw)
            report["readback_sha256"] = sha256(raw)
            if execute:
                require(
                    os.path.samestat(work.stat(), os.fstat(wd))
                    and guest.resolve() == guest
                    and set(guest.iterdir()) == {guest / "Image", guest / "initrd.gz"},
                    "guest_parent",
                )
                require(
                    sha256_file(guest / "Image") == KERNEL
                    and sha256_file(guest / "initrd.gz") == (size, digest),
                    "launch_identity",
                )
                evidence(wd, "launch.once", sha256(raw).encode())
                report.update(status="attempt")
                with w.fresh(wd, "winvk-attempt.json") as record:
                    record.write(json.dumps(report, sort_keys=True).encode())
                with (
                    w.fresh(wd, "winvk-console.log") as console,
                    w.fresh(wd, "winvk-timing.log") as timing,
                ):
                    code, log = clock.capture(guest, console, timing)
                report.update(
                    qemu_exit=code, console_sha256=sha256(log), console_bytes=len(log)
                )
                with w.fresh(wd, "winvk-exit.json") as record:
                    record.write(json.dumps(report, sort_keys=True).encode())
                evaluate(code, log, colors)
                report.update(
                    status="passed",
                    pixel_sha256=sha256(expected(colors)[0]),
                    exit=expected(colors)[1],
                )
        evidence(wd, "completion.json", json.dumps(report, sort_keys=True).encode())
        return report


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("--inputs-dir", "--extra-dir", "--artifacts-dir", "--work-dir"):
        parser.add_argument(flag, required=True, type=Path)
    parser.add_argument("--corrected-host", action="store_true", required=True)
    parser.add_argument(
        "--build-probes",
        action="store_true",
        help="Build both probes using the pinned installed nightly instead of supplying them",
    )
    parser.add_argument("--run-guest", action="store_true")
    args = parser.parse_args()
    try:
        result = prepare(
            args.inputs_dir,
            args.extra_dir,
            args.artifacts_dir,
            args.work_dir,
            corrected_host=args.corrected_host,
            build_probes=args.build_probes,
            execute=args.run_guest,
        )
    except (
        OSError,
        f.ComposeError,
        f.RunnerError,
        SmokeError,
        tarfile.TarError,
        subprocess.SubprocessError,
        KeyError,
        ValueError,
        struct.error,
        zlib.error,
        EOFError,
        StopIteration,
    ) as exc:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": str(exc)
                    if isinstance(exc, SmokeError)
                    else type(exc).__name__,
                }
            )
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
