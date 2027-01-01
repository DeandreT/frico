# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Stage the missing PICO shared libraries for the ARM64 Steam Frame base."""

import argparse
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import stat

from . import smoke
from ._smoke_manifest import DriverClosureManifest, DriverSmokeError
from ._smoke_sysroot import _validate_fresh_output_dir

# Keep the system loader, graphics stack and existing ABI providers from Valve.
PROVIDERS = frozenset(
    {"blas", "cblas", "fmt", "imath", "lapack", "libjxl", "opencv", "openexr"}
)


PROFILES = {
    "0.3.0": PROVIDERS,
    "0.5.11": PROVIDERS - {"fmt", "libjxl"},
}

# SteamOS vr/aarch64 20261201.6121205: fmt 12.1.0-2 and libjxl 0.11.2-2.
# The older fmt package even uses the same filename. Check the bytes too.
NATIVE_0511 = {
    "libfmt.so.12": (
        "libfmt.so.12.1.0",
        "02bd4f7e3c7e58d8f38c23f2d5c5d3c26948cc22dcd668bbed4aa022908a0c56",
    ),
    "libjxl.so.0.11": (
        "libjxl.so.0.11.2",
        "265b0264e7f10dc5ceefa49073688122d12435f92622b105cf1d74fb91f776e3",
    ),
    "libjxl_cms.so.0.11": (
        "libjxl_cms.so.0.11.2",
        "4f524f70cfd23a0758a04e6ddd147ddd252e3cd681edfdd52714fb8345a140de",
    ),
    "libjxl_threads.so.0.11": (
        "libjxl_threads.so.0.11.2",
        "545ae0742f8598ba1f0d4055e166d6fd51434d795614047c31cb6e0de6bcadb7",
    ),
}


def frame_manifest(profile: str = "0.3.0") -> DriverClosureManifest:
    if profile not in PROFILES:
        raise DriverSmokeError("Unknown Steam Frame provider profile")
    providers = PROFILES[profile]
    full = smoke.compose_service_basalt_manifest(
        smoke.load_manifest(), smoke.load_service_basalt_delta()
    )
    packages = tuple(pkg for pkg in full.packages if pkg.name in providers)
    files = {path for pkg in packages for path in pkg.extract_files}
    if {pkg.name for pkg in packages} != providers or any(
        Path(path).parent != Path("usr/lib") or ".so." not in path for path in files
    ):
        raise DriverSmokeError("Unexpected Steam Frame library selection")
    return replace(
        full,
        packages=packages,
        expected_member_digests={
            path: spec
            for path, spec in full.expected_member_digests.items()
            if path in files
        },
    )


def _check_native(root: Path, manifest: DriverClosureManifest) -> None:
    lib = root.absolute() / "usr/lib"
    if lib == Path("/usr/lib") or lib.resolve(strict=True) != lib:
        raise DriverSmokeError("Expected a physical restored Frame library directory")
    for soname, (target, digest) in NATIVE_0511.items():
        link = lib / soname
        member = lib / target
        if (
            not link.is_symlink()
            or os.readlink(link) != target
            or not stat.S_ISREG(member.lstat().st_mode)
            or sha256(member.read_bytes()).hexdigest() != digest
        ):
            raise DriverSmokeError(f"Unexpected 0.5.11 native provider: {soname}")
    for pkg in manifest.packages:
        for name in pkg.extract_files:
            path = root / name
            if path.is_symlink() or path.exists():
                raise DriverSmokeError(f"Provider would shadow a base entry: {name}")


def stage(
    packages: Path,
    output: Path,
    *,
    profile: str = "0.3.0",
    base_root: Path | None = None,
) -> None:
    manifest = frame_manifest(profile)
    if profile == "0.5.11":
        if base_root is None:
            raise DriverSmokeError("Supply the restored 0.5.11 base with --base-root")
        _validate_fresh_output_dir(output, [base_root], label="output")
        _check_native(base_root, manifest)
    elif base_root is not None:
        raise DriverSmokeError("--base-root requires --profile 0.5.11")
    smoke.stage_verified_sysroot(manifest, packages, output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=PROFILES, default="0.3.0")
    parser.add_argument("--base-root", type=Path)
    args = parser.parse_args()
    try:
        stage(
            args.inputs_dir, args.output, profile=args.profile, base_root=args.base_root
        )
    except (DriverSmokeError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
