# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Stage the missing PICO shared libraries for the ARM64 Steam Frame base."""

import argparse
from dataclasses import replace
from pathlib import Path

from . import smoke
from ._smoke_manifest import DriverClosureManifest, DriverSmokeError

# Keep the system loader, graphics stack and existing ABI providers from Valve.
PROVIDERS = frozenset(
    {"blas", "cblas", "fmt", "imath", "lapack", "libjxl", "opencv", "openexr"}
)


def frame_manifest() -> DriverClosureManifest:
    full = smoke.compose_service_basalt_manifest(
        smoke.load_manifest(), smoke.load_service_basalt_delta()
    )
    packages = tuple(pkg for pkg in full.packages if pkg.name in PROVIDERS)
    files = {path for pkg in packages for path in pkg.extract_files}
    if {pkg.name for pkg in packages} != PROVIDERS or any(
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


def stage(packages: Path, output: Path) -> None:
    smoke.stage_verified_sysroot(frame_manifest(), packages, output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        stage(args.inputs_dir, args.output)
    except (DriverSmokeError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
