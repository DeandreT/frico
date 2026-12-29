# SPDX-License-Identifier: MIT
"""Emit comparison data for the optional discovery build, never a search path."""

from pathlib import Path

from functional import LEAF, PINS, pinned


def generate() -> None:
    runtime = Path(
        "SteamLinuxRuntime_4-arm64/steamrt4_platform_4.0.20261110.268882/files/lib/aarch64-linux-gnu"
    )
    for name, directory in (("frame", Path("frame/usr/lib")), ("steamrt4", runtime)):
        data = pinned(directory / LEAF, PINS[name])
        print(f"_Alignas(8) static const unsigned char {name}[] =")
        for offset in range(0, len(data), 32):
            print(
                '"' + "".join(f"\\x{x:02x}" for x in data[offset : offset + 32]) + '"'
            )
        print(";")
    print(
        "static const struct { const char *name; const unsigned char *data; size_t size; } refs[] = {"
    )
    for name in PINS:
        print(f'{{"{name}", {name}, sizeof {name} - 1}},')
    print("};")


if __name__ == "__main__":
    generate()
