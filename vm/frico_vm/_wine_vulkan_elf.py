# SPDX-License-Identifier: MIT
"""Bounded static analysis of already authenticated fixture members."""

from collections.abc import Iterable
import hashlib
import json
from pathlib import Path
import re
import stat
import struct

from . import guest_fex as f
from . import guest_fex_vulkan as v
from . import guest_fex_wine as w
from ._wine_vulkan_archive import GUEST, HOST_PIN, INIT
from ._wine_vulkan_pe import closure
from .guest_gamescope import SmokeError, require, sha256


def inspect_elf(scratch: Path, data: bytes, host: bool) -> str:
    tmp = scratch / "inspect-elf"
    with tmp.open("xb") as stream:
        stream.write(data)
    try:
        if host:
            # LLVM selects its output dialect from argv[0]; keep the readelf alias.
            code, out = f.run_bounded(
                [
                    "/usr/bin/llvm-readelf",
                    "-W",
                    "-l",
                    "-d",
                    "-n",
                    "--dyn-syms",
                    "-V",
                    str(tmp),
                ],
                timeout=12,
                limit=4 << 20,
                label="host_elf",
            )
            require(code == 0, "host_elf")
            return out.decode()
        return f.tool("readelf", "-W", "-l", "-d", str(tmp)).decode()
    finally:
        tmp.unlink()


def static_init(data: bytes) -> None:
    f.elf(data, 183)
    entry, offset = struct.unpack_from("<QQ", data, 24)
    length, count = struct.unpack_from("<HH", data, 54)
    require(length == 56 and count == 9 and (offset == 64), "elf_verification")
    loads = []
    stack = []
    relro = False
    for i in range(count):
        kind, flags, pos, va, _, size, mem, align = struct.unpack_from(
            "<II6Q", data, offset + i * length
        )
        require(kind not in (2, 3) and pos + size <= len(data), "elf_verification")
        if kind == 1:
            require(
                size <= mem
                and flags & 3 != 3
                and (align == 65536)
                and (pos % align == va % align),
                "elf_verification",
            )
            loads.append((flags, va, va + size))
        if kind == 0x6474E551:  # PT_GNU_STACK
            stack.append(flags)
        if kind == 0x6474E552:  # PT_GNU_RELRO
            relro = True
    require(
        [x[0] for x in loads] == [4, 5, 6, 6] and stack == [6] and relro,
        "elf_verification",
    )
    require(
        any((f == 5 and lo <= entry < hi for f, lo, hi in loads)), "elf_verification"
    )
    require((len(data), sha256(data)) == INIT, "elf_verification")


def check_host(data: bytes, scratch: Path) -> None:
    size, h = HOST_PIN
    build_id = "6cc1295cd8327ba6"
    require((len(data), sha256(data)) == (size, h), "elf_verification")
    v.machine(data, 183)
    require(struct.unpack_from("<HHIQ", data, 16) == (3, 183, 1, 0), "elf_verification")
    text = inspect_elf(scratch, data, True)
    require(re.findall("Build ID: (\\w+)", text) == [build_id], "elf_verification")
    require(
        re.findall("Library soname: \\[(.*?)\\]", text) == ["libvulkan-host.so"],
        "elf_verification",
    )
    require(
        re.findall("Shared library: \\[(.*?)\\]", text)
        == ["libstdc++.so.6", "libm.so.6", "libgcc_s.so.1", "libc.so.6"],
        "elf_verification",
    )
    require(
        not re.search("RPATH|RUNPATH|NODEFLIB|INTERP|TEXTREL", text), "elf_verification"
    )
    require(
        re.search(
            "FUNC\\s+GLOBAL\\s+DEFAULT\\s+\\d+\\s+fexthunks_exports_libvulkan$",
            text,
            re.MULTILINE,
        ),
        "elf_verification",
    )
    require(
        "GNU_RELRO" in text and re.search("GNU_STACK .* RW ", text), "elf_verification"
    )
    require("GLIBC_2.34" in text and "GLIBCXX_3.4.29" in text, "elf_verification")


def verify(
    scratch: Path,
    rows: Iterable[tuple[str, int, bytes]],
    bridge: str,
    imports: dict[bytes, tuple[bytes, ...]],
) -> None:
    modes = {}
    links = {}
    elf: dict[str, tuple[int, list[str]]] = {}
    interp = {}
    sonames = {}
    pins = {}
    windows = {}
    selection = hashlib.sha256()
    count = selected = 0
    for name, mode, b in rows:
        size = len(b)
        modes[name] = mode
        if name == v.HOST:
            check_host(b, scratch)
        if stat.S_ISLNK(mode):
            links[name] = b.decode()
        if stat.S_ISREG(mode) and (w.selected(name) or name == bridge):
            selection.update(name.encode() + b"\x00" + hashlib.sha256(b).digest())
            count += 1
            selected += size
        if name == "probe.exe" or (
            name.startswith("usr/lib/wine/x86_64-windows/")
            and name.endswith((".dll", ".exe"))
        ):
            windows[Path(name).name.lower()] = b
        if name == "challenge":
            require(
                len(b) == 8 and b[:4] != b[4:] and stat.S_IMODE(mode) == 0o400,
                "challenge_mode",
            )
        if name == v.ICD:
            require(
                json.loads(b)["ICD"]["library_path"] == "libvulkan_lvp.so",
                "elf_verification",
            )
        if name in ("probe.exe", "init", v.HOST, "rootfs/usr/lib/libvulkan.so.1"):
            pins[name] = sha256(b)
        if not b.startswith(b"\x7fELF"):
            continue
        arch = int.from_bytes(b[18:20], "little")
        require(arch in (62, 183), "elf_verification")
        if name.endswith(("ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1")):
            require(b"/usr/lib/\x00" in b, "elf_verification")
        if name.endswith("/win32u.so"):
            require(b"libvulkan.so.1\x00" in b, "elf_verification")
        out = inspect_elf(scratch, b, False)
        require(
            not re.search("\\((?:RUNPATH|RPATH)\\)|NODEFLIB", out), "elf_verification"
        )
        interp[name] = re.findall("Requesting program interpreter: (.*?)\\]", out)
        sonames[name] = re.findall("Library soname: \\[(.*?)\\]", out)
        elf[name] = (arch, re.findall("Shared library: \\[(.*?)\\]", out))
    require(len(modes) == 1846 and modes["TRAILER!!!"] == 0, "elf_verification")
    require(links == {"lib": "usr/lib"}, "elf_verification")
    require(
        pins["probe.exe"]
        == "1bdb1b6fbcab5c42d04bab543d3a5ce4bdfd314152cb3c112d48ac3abb91d56b",
        "elf_verification",
    )
    require(pins[v.HOST] == HOST_PIN[1], "elf_verification")
    require(pins["rootfs/usr/lib/libvulkan.so.1"] == GUEST, "elf_verification")
    require(pins["init"] == INIT[1], "elf_verification")
    require(
        (count, selected, selection.hexdigest())
        == (
            1758,
            413815128,
            "da1038d27709bae498d7110cacfdd0aefab960490cdf81f3a001e35d017b978d",
        ),
        "elf_verification",
    )
    closure(windows, imports)
    unix = "usr/lib/wine/x86_64-unix/"
    for n in ("usr/bin/wine", "usr/bin/wineserver", unix + "wine"):
        require(
            interp[n] == [f.INTERP] and elf["rootfs" + interp[n][0]][0] == 62,
            "elf_verification",
        )
    for exe in f.TOOLS:
        require(
            interp["usr/bin/" + exe] == ["/lib/ld-linux-aarch64.so.1"],
            "elf_verification",
        )
        require(
            elf[links["lib"] + "/ld-linux-aarch64.so.1"][0] == 183, "elf_verification"
        )
    require(
        sonames["rootfs" + f.INTERP] == ["ld-linux-x86-64.so.2"], "elf_verification"
    )
    require(elf["usr/bin/wine"] == (62, ["libc.so.6"]), "elf_verification")
    require(
        set(elf["rootfs/usr/lib/libvulkan.so.1"][1])
        == {"libstdc++.so.6", "libm.so.6", "libgcc_s.so.1", "libc.so.6"},
        "elf_verification",
    )
    require("ntdll.so" in elf[unix + "win32u.so"][1], "elf_verification")
    require({"ntdll.so", "win32u.so"} <= set(elf[bridge][1]), "elf_verification")

    def resolve(files: dict[str, tuple[int, list[str]]], source: str, lib: str) -> str:
        arch = files[source][0]
        require("/" not in lib, "elf_verification")
        target = ("rootfs/" if arch == 62 else "") + "usr/lib/" + lib
        if arch == 62 and lib == "ld-linux-x86-64.so.2":
            target = "rootfs" + f.INTERP
        if source.startswith(unix) and lib in ("ntdll.so", "win32u.so"):
            target = unix + lib
        if target not in files or files[target][0] != arch:
            raise FileNotFoundError(source, lib, target)
        return target

    for arch in (62, 183):
        edges = [
            (name, lib, resolve(elf, name, lib))
            for name, (machine, deps) in elf.items()
            if machine == arch
            for lib in deps
        ]
        require(len(edges) == {62: 48, 183: 126}[arch], "elf_verification")
        require(
            sum((machine == arch for machine, _ in elf.values()))
            == {62: 25, 183: 39}[arch],
            "elf_count",
        )
    require(
        resolve(elf, unix + "win32u.so", "libvulkan.so.1")
        == "rootfs/usr/lib/libvulkan.so.1",
        "elf_verification",
    )
    require(
        resolve(elf, v.HOST, "libvulkan.so.1") == "usr/lib/libvulkan.so.1",
        "elf_verification",
    )
    require(
        resolve(elf, "usr/lib/libvulkan.so.1", "libvulkan_lvp.so")
        == "usr/lib/libvulkan_lvp.so",
        "elf_verification",
    )
    for target, source, lib in [
        ("usr/lib/libvulkan_lvp.so", "usr/lib/libvulkan.so.1", "libvulkan_lvp.so"),
        ("rootfs/usr/lib/libvulkan.so.1", unix + "win32u.so", "libvulkan.so.1"),
        (
            "rootfs/usr/lib/libstdc++.so.6",
            "rootfs/usr/lib/libvulkan.so.1",
            "libstdc++.so.6",
        ),
    ]:
        limited = elf.copy()
        del limited[target]
        try:
            resolve(limited, source, lib)
        except FileNotFoundError:
            pass
        else:
            raise SmokeError("missing_dependency")
    for target in (v.HOST, "usr/lib/libvulkan_lvp.so", unix + "ntdll.so"):
        require(
            stat.S_ISREG(modes[target])
            and sum(Path(k).name == Path(target).name for k in elf) == 1,
            "elf_verification",
        )
        remaining = elf.copy()
        del remaining[target]
        require(
            target not in remaining
            and {v.HOST, "usr/lib/libvulkan_lvp.so", unix + "ntdll.so"} - {target}
            <= remaining.keys(),
            "elf_verification",
        )
