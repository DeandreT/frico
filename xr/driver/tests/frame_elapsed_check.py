# SPDX-License-Identifier: MIT
"""Check the test-only plugin in a fresh verified ARM64 user-mode closure."""

import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from frico_xr_driver import openvr_lifecycle as lifecycle
from frico_xr_driver import smoke

COMBINED_PIN = (
    1_671_976,
    "5688195d7389211bc8d501a8b5e71ffdb0765aedec691183622b2c1b2bcfa581",
    "b12a23088cb3461c6ee25c1a105528e55f928786",
)

PIN = (
    1_671_000,
    "fa2ce9b94bc1c3780e8b5348b9d224b4c6785b59e6fa2ea1efdc1610c5b10d39",
    "339c13957f5630562549085c01e4847c4ff9a772",
)


def verify(path: Path, pin: tuple[int, str, str]) -> None:
    data = path.read_bytes()
    identity = (
        len(data),
        hashlib.sha256(data).hexdigest(),
        lifecycle._extract_elf_build_id_bytes(data),
    )
    if (
        identity != pin
        or data[:6] != b"\x7fELF\x02\x01"
        or data[16:20] != b"\x03\x00\xb7\x00"
    ):
        raise ValueError("unexpected test ELF")


def check(root: Path, combined: bool) -> None:
    product = root / "test-only"
    plugin = product / "driver_monado.so"
    pin = COMBINED_PIN if combined else PIN
    verify(plugin, pin)
    symbols = subprocess.check_output(
        ["nm", "-DC", "--defined-only", plugin], text=True
    )
    if not re.search(r" T HmdDriverFactory$", symbols, re.MULTILINE):
        raise ValueError("missing OpenVR factory")
    if "PositionHistory::step(" not in symbols or "timing::" in symbols:
        raise ValueError("unexpected transition or diagnostic symbols")
    tags = subprocess.check_output(["readelf", "-dW", plugin], text=True)
    if "RPATH" in tags or "RUNPATH" in tags:
        raise ValueError("unexpected runtime search path")
    needed = re.findall(r"NEEDED.*?\[(.*?)\]", tags)
    versions = subprocess.check_output(["readelf", "-VW", plugin], text=True)
    glibc = max(
        tuple(map(int, v.split("."))) for v in re.findall(r"GLIBC_([0-9.]+)", versions)
    )
    if glibc > (2, 39):
        raise ValueError("newer than Frame glibc")
    print("AArch64 HmdDriverFactory GLIBC", glibc, "NEEDED", needed, flush=True)
    manifest = smoke.load_manifest(smoke.DEFAULT_MANIFEST_PATH)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        sysroot = Path(tmp) / "root"
        staged = smoke.stage_verified_sysroot(manifest, root / "pkg", sysroot)
        print("verified ELF members", staged["verified_elf_members_count"], flush=True)
        dest = sysroot / lifecycle.DRIVER_GUEST_REL
        lifecycle._verify_pinned_driver_file(dest, "stock", label="private predecessor")
        dest.unlink()
        shutil.copyfile(plugin, dest)
        target = "/" + lifecycle.DRIVER_GUEST_REL
        bins = sysroot / "usr/bin"
        bins.mkdir(exist_ok=True)
        probes = ["controls", "provider"]
        if combined:
            probes.append("combined")
        for name in probes:
            shutil.copy2(product / name, bins / name)
        cases = [["/usr/lib/ld-linux-aarch64.so.1", "--list", target]]
        if combined:
            cases.append(["/usr/bin/provider", target, "abi"])
        cases.extend(
            [
                ["/usr/bin/provider", target, "missing-settings"],
                ["/usr/bin/provider", target, "no-hardware"],
                ["/usr/bin/controls"],
            ]
        )
        if combined:
            cases.append(["/usr/bin/combined"])
        for args in cases:
            verify(dest, pin)
            cmd = smoke.build_isolated_qemu_cmd(sysroot, args)
            result = subprocess.run(
                cmd, check=False, capture_output=True, text=True, timeout=30
            )
            if result.returncode:
                raise RuntimeError(
                    (
                        args,
                        result.returncode,
                        result.stdout[-800:],
                        result.stderr[-800:],
                    )
                )
            if "--list" in args:
                if "not found" in result.stdout or any(
                    lib not in result.stdout for lib in needed
                ):
                    raise ValueError("incomplete loader resolution")
                print("ARM64 loader resolved direct dependencies", flush=True)
            else:
                print(result.stdout.strip(), flush=True)


if __name__ == "__main__":
    if sys.argv[2:] not in ([], ["--combined"]):
        raise SystemExit("expected WORK [--combined]")
    check(Path(sys.argv[1]).resolve(strict=True), bool(sys.argv[2:]))
