# SPDX-License-Identifier: MIT
"""Print the fixed runtime inputs offline. Never acquire or execute packages."""

from collections.abc import Generator
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path

from . import _wine_vulkan_archive as pins
from . import guest_fex as f
from . import guest_fex_vulkan as v
from . import guest_fex_wine as w
from .guest_compose import regular_at, stamp
from .guest_gamescope import require, sha256

Catalog = dict[str, tuple[int, str]]
MANIFEST = "7f037c402de77aca0a2044fc933baabfb21b3c554b6afd8b457bb247f2c50ae7"
SUBSET = "33828c9eb3175d53037e8ab3fa6b5d4a1ae721bc780b68b7b19570e2fd4f505f"


def catalogs() -> tuple[Catalog, Catalog]:
    raw = (v.VM / "manifests/gamescope_software_smoke.json").read_bytes()
    require(sha256(raw) == MANIFEST, "arm_manifest")
    manifest = json.loads(raw)
    want = {
        manifest["runtime_links"].get("usr/lib/" + n, "usr/lib/" + n).lstrip("/")
        for n in v.NATIVE
    }
    want.remove("usr/lib/libvulkan.so.1")
    want.update(("usr/lib/libvulkan.so.1.4.370", v.ICD))
    extra: Catalog = {}
    for pkg in manifest["packages"]:
        if want.intersection(pkg["files"]):
            require(
                pkg["source"] == "alarm"
                and pkg["arch"] == "aarch64"
                and pkg["licenses"],
                "arm_origin",
            )
            want.difference_update(pkg["files"])
            extra[pkg["filename"]] = (pkg["size"], pkg["sha256"])
    encoded = "".join(f"{n} {s} {h}\n" for n, (s, h) in sorted(extra.items()))
    require(
        not want and len(extra) == 25 and sha256(encoded.encode()) == SUBSET,
        "arm_subset",
    )
    # The Linux-only smoke test's two ARM runtime archives never enter this image.
    base = {n: pin for n, pin in f.PINS.items() if n not in (f.GLIBC, f.GCC)}
    base.update(w.WINE_PINS)
    for name, pin in v.EXTRA.items():
        (base if name in (v.GCC, v.GCC + ".sig") else extra)[name] = pin
    require((len(base), len(extra)) == (11, 28), "input_count")
    return base, extra


def artifacts(build: bool) -> Catalog:
    result: Catalog = {"libvulkan-host.so": pins.HOST_PIN}
    if not build:
        result.update({"init": pins.INIT, "probe.exe": pins.PE})
    return result


def identities(fd: int, expected: Catalog) -> dict[str, tuple[int, int, int, int, int]]:
    result = {}
    for name, (size, digest) in expected.items():
        require(Path(name).name == name and 0 < size <= 128 << 20, "input_name")
        with regular_at(fd, name, failure="input_type") as stream:
            before = stamp(stream)
            st = os.fstat(stream.fileno())
            require(
                st.st_uid == os.getuid()
                and st.st_nlink == 1
                and st.st_size == size
                and not st.st_mode & 0o022,
                "input_metadata",
            )
            h = hashlib.sha256()
            left = size
            while left:
                part = stream.read(min(1 << 20, left))
                require(part, "input_short")
                h.update(part)
                left -= len(part)
            require(
                not stream.read(1)
                and h.hexdigest() == digest
                and stamp(stream) == before,
                "input_identity",
            )
            result[name] = before
    return result


@contextmanager
def custody(
    base: int, extra: int, art: int, build: bool
) -> Generator[None, None, None]:
    groups = (*catalogs(), artifacts(build))

    def snapshot() -> list[dict[str, tuple[int, int, int, int, int]]]:
        return [
            identities(fd, group)
            for fd, group in zip((base, extra, art), groups, strict=True)
        ]

    before = snapshot()
    try:
        yield
    finally:
        require(catalogs() == groups[:2] and snapshot() == before, "input_change")


if __name__ == "__main__":
    base, extra = catalogs()
    print(
        json.dumps(
            {"inputs": base, "extra": extra, "artifacts": artifacts(False)},
            sort_keys=True,
            indent=2,
        )
    )
