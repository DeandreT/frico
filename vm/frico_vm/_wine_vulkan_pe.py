# SPDX-License-Identifier: MIT
"""Resolve the pinned Wine API-set, forwarders and static imports."""

from collections.abc import Iterator
import struct

from .guest_gamescope import require


class PE:
    def __init__(self, b: bytes) -> None:
        self.b = b
        h = self.u32(60)
        require(
            b[:2] == b"MZ"
            and b[h : h + 6] == b"PE\x00\x00d\x86"
            and (self.u16(h + 24) == 523),
            "pe_verification",
        )
        self.dir = h + 136
        sec = h + 24 + self.u16(h + 20)
        require(0 < self.u16(h + 6) <= 96, "pe_sections")
        self.sections = [
            struct.unpack_from("<8sIIII12xI", b, sec + 40 * i)
            for i in range(self.u16(h + 6))
        ]
        self.exports: dict[int, int] = {}
        self.names: dict[str, int] = {}
        self.start, self.size = struct.unpack_from("<II", b, self.dir)
        if self.start:
            base, count, names, funcs, nptr, ordinals = struct.unpack_from(
                "<6I", b, self.pos(self.start) + 16
            )
            require(count <= 65536 and names <= 65536, "pe_exports")
            for i in range(count):
                self.exports[base + i] = self.u32(self.pos(funcs + 4 * i))
            for i in range(names):
                self.names[self.string(self.u32(self.pos(nptr + 4 * i)))] = (
                    base + self.u16(self.pos(ordinals + 2 * i))
                )

    def pos(self, rva: int, code: bool = False) -> int:
        for name, size, v, raw, off, flags in self.sections:
            if v <= rva < v + raw and off + rva - v < len(self.b):
                require(not code or flags & 0x20000000, "pe_executable_section")
                return int(off + rva - v)
        raise ValueError(hex(rva))

    def u16(self, p: int) -> int:
        return int(struct.unpack_from("<H", self.b, p)[0])

    def u32(self, p: int) -> int:
        return int(struct.unpack_from("<I", self.b, p)[0])

    def string(self, r: int) -> str:
        p = self.pos(r)
        return self.b[p : self.b.index(0, p, p + 4096)].decode("ascii")

    def imports(self) -> Iterator[tuple[str, str | int]]:
        r = self.u32(self.dir + 8)
        if not r:
            return
        p = self.pos(r)
        budget = 4096
        while self.u32(p + 12):
            budget -= 1
            require(budget > 0, "pe_descriptors")
            dll = self.string(self.u32(p + 12)).lower()
            ptr = self.pos(self.u32(p) or self.u32(p + 16))
            while value := struct.unpack_from("<Q", self.b, ptr)[0]:
                budget -= 1
                require(budget > 0, "pe_import_count")
                yield (dll, value & 65535 if value >> 63 else self.string(value + 2))
                ptr += 8
            p += 20


def closure(files: dict[str, bytes], imports: dict[bytes, tuple[bytes, ...]]) -> None:
    from functools import cache

    @cache
    def pe(n: str) -> PE:
        return PE(files[n])

    schema = pe("apisetschema.dll")
    off = next(row[4] for row in schema.sections if row[0] == b".apiset\x00")
    s = schema.b[off:]
    ver, size, _, count, start, table, factor = struct.unpack_from("<7I", s)
    require((ver, size, count, factor) == (6, 83024, 672, 31), "pe_verification")
    hashes = list(struct.iter_unpack("<II", s[table : table + count * 8]))
    require(hashes == sorted(hashes), "pe_verification")

    def text(p: int, length: int) -> str:
        require(p + length <= size, "api_set_string")
        return s[p : p + length].decode("utf-16le").lower()

    alias: dict[str, str] = {}
    for i in range(count):
        _, n, length, h, v, c = struct.unpack_from("<6I", s, start + i * 24)
        src = text(n, length) + ".dll"
        require(v + c * 20 <= size, "api_set_values")
        values = [
            text(p, pl)
            for _, k, kl, p, pl in struct.iter_unpack("<5I", s[v : v + 20 * c])
            if kl == 0
        ]
        if len(values) == 1:
            alias[src] = values[0]
        if src.encode() in imports:
            val = 0
            for ch in text(n, h):
                val = (val * factor + ord(ch)) & 0xFFFFFFFF
            require(
                (val, i) in hashes and c == 1 and (values == ["ucrtbase.dll"]),
                "pe_verification",
            )
    pending = ["probe.exe", "vulkan-1.dll", "wineboot.exe", "ntdll.dll", "win32u.dll"]
    checked: set[str] = set()

    def resolve(name: str, key: str | int, code: bool = False) -> None:
        for _ in range(16):
            name = alias.get(name, name)
            mod = pe(name)
            if name not in checked:
                pending.append(name)
            ordinal = mod.names[key] if isinstance(key, str) else key
            addr = mod.exports[ordinal]
            require(addr, "pe_verification")
            if not mod.start <= addr < mod.start + mod.size:
                mod.pos(addr, code)
                return
            target, key = mod.string(addr).rsplit(".", 1)
            name = target.lower() + ".dll"
            if key.startswith("#"):
                key = int(key[1:])
        raise ValueError("forwarder depth")

    direct = list(pe("probe.exe").imports())
    require(
        sorted(direct)
        == sorted(
            (
                (lib.decode().lower(), api.decode())
                for lib, apis in imports.items()
                for api in apis
            )
        ),
        "pe_verification",
    )
    for name, key in direct + [("vulkan-1.dll", "vkGetInstanceProcAddr")]:
        resolve(name, key, True)
    total = 0
    while pending:
        mod = pending.pop()
        if mod in checked:
            continue
        checked.add(mod)
        for lib, key in pe(mod).imports():
            total += 1
            require(total <= 3266, "pe_edges")
            resolve(lib, key)
    require((len(checked), total) == (17, 3266), "pe_verification")
