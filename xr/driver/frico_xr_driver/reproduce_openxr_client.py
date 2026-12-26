# SPDX-License-Identifier: MIT
"""Build only Monado's pinned Linux x86-64 OpenXR IPC client, offline."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from frico_xr_driver import reproduce_repaired_driver as recipe
from frico_xr_driver._smoke_manifest import DriverSmokeError
from frico_xr_driver._smoke_sysroot import _extract_elf_build_id_bytes
from frico_xr_driver.smoke import _validate_work_dir

TAG = "v25.1.0"
TAG_OBJECT = "a9852583c64d4578b6245bf36e3f4c5543a2f3f8"
TAG_SHA = "e84f5465be37f9a0ba4cba0c4d469bc72f80aea6b19229e779ccb5a57d92b867"
COMMIT_SHA = "a71bd5a1f8121fd5abdd6f419fd5146a19b6912297f129b7b4018db10f3c8626"
CLIENT = "libopenxr_monado.so"
SIZE = 1_212_544
SHA256 = "9b351fc3b7552c0dcbb7676bcc8904378b8f8251042086d7e4999b895d670eb0"
BUILD_ID = "7f8db47433a11acbcdb9cb1d0f1ce3b05421e5ce"
PROTOCOL_SHA = "5a59a51f50988de6e87c69a120ccaad06c05b71bf657fcb42f487af048c4ff4e"
NEEDED = frozenset(
    ("libvulkan.so.1", "libstdc++.so.6", "libm.so.6", "libgcc_s.so.1", "libc.so.6")
)


def _sandbox(src: Path, build: Path, checkout: Path) -> list[str]:
    # Expose only the official shallow clone's objects and detached references,
    # never local Git config, hooks, working files or an inherited Git environment.
    metadata = checkout / ".git"
    args = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--bind",
        str(build),
        "/build",
        "--ro-bind",
        str(src),
        "/src",
        "--chdir",
        "/src",
    ]
    for name in ("bin", "sbin", "lib", "lib64"):
        args.extend(["--symlink", f"usr/{name}", f"/{name}"])
    for name in ("HEAD", "packed-refs", "shallow", "objects"):
        path = metadata / name
        if path.resolve(strict=True) != path:
            raise DriverSmokeError(f"Unexpected Git metadata alias: {name}")
        args.extend(["--ro-bind", str(path), f"/src/.git/{name}"])
    for key, value in {
        "PATH": "/usr/bin",
        "HOME": "/tmp",
        "LC_ALL": "C",
        "TZ": "UTC",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "SOURCE_DATE_EPOCH": recipe.SOURCE_DATE_EPOCH,
    }.items():
        args.extend(["--setenv", key, value])
    return args


def _run(prefix: list[str], *args: str, timeout: int = 90) -> bytes:
    result = subprocess.run(
        [*prefix, *args],
        env={"PATH": "/usr/bin", "LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode:
        detail = (result.stdout[-2200:] + result.stderr[-1800:]).decode(
            "utf-8", "replace"
        )
        raise DriverSmokeError(f"{args[0]} failed ({result.returncode}): {detail}")
    return result.stdout


def _verify_git(prefix: list[str]) -> None:
    ref = f"refs/tags/{TAG}"
    actual = (
        _run(prefix, "git", "rev-parse", "HEAD", ref, ref + "^{}").decode().splitlines()
    )
    if actual != [recipe.MONADO_COMMIT, TAG_OBJECT, recipe.MONADO_COMMIT]:
        raise DriverSmokeError(
            "Expected official detached Monado commit and annotated tag"
        )
    for kind, name, sha in (("tag", ref, TAG_SHA), ("commit", "HEAD", COMMIT_SHA)):
        if (
            hashlib.sha256(_run(prefix, "git", "cat-file", kind, name)).hexdigest()
            != sha
        ):
            raise DriverSmokeError(f"Unexpected Monado {kind} object")
    if (
        _run(prefix, "git", "describe", "--tags", "--always", "HEAD").strip()
        != TAG.encode()
    ):
        raise DriverSmokeError("Monado git describe does not match the release")


def _sources(stage: Path, monado: Path, overpressure: Path) -> Path:
    src = stage / "monado"
    patches = stage / "overpressure"
    for archive, size, sha, prefix, dest in (
        (
            monado,
            recipe.MONADO_TARBALL_BYTES,
            recipe.MONADO_TARBALL_SHA256,
            f"monado-{recipe.MONADO_COMMIT}/",
            src,
        ),
        (
            overpressure,
            recipe.OVERPRESSURE_TARBALL_BYTES,
            recipe.OVERPRESSURE_TARBALL_SHA256,
            f"packages-{recipe.OVERPRESSURE_COMMIT}/phoenix/pico4-monado/",
            patches,
        ),
    ):
        data = recipe._verify_pinned_tarball(
            archive, expected_bytes=size, expected_sha256=sha, label=archive.name
        )
        recipe._safe_extract_tar_gz(data, strip_prefix=prefix, dest=dest)
    if recipe._verify_pkgbuild_files_as_data(patches) != 105:
        raise DriverSmokeError("Incomplete Overpressure source checks")
    recipe._run_checked(
        ["/usr/bin/patch", "--batch", "--fuzz=0", "-p1", "-d", str(src)],
        env={"PATH": "/usr/bin", "LC_ALL": "C"},
        stdin_bytes=(patches / "monado-vk-mutex-init-failure.patch").read_bytes(),
        timeout=30,
        label="Apply pinned Vulkan mutex repair",
    )
    # Empty mount points for the sandbox's read-only Git metadata.
    git = src / ".git"
    git.mkdir()
    (git / "objects").mkdir()
    (git / "refs").mkdir()
    for name in ("HEAD", "packed-refs", "shallow"):
        (git / name).touch()
    return src


def _build(stage: Path, checkout: Path, monado: Path, overpressure: Path) -> Path:
    src = _sources(stage, monado, overpressure)
    build = stage / "build"
    build.mkdir()
    prefix = _sandbox(src, build, checkout.resolve(strict=True))
    _verify_git(prefix)
    enabled = (
        "MODULE_IPC",
        "MODULE_OPENXR_STATE_TRACKER",
        "FEATURE_OPENXR",
        "FEATURE_CLIENT_WITHOUT_SERVICE",
        "FEATURE_OPENXR_HEADLESS",
        "HAVE_VULKAN",
        "MODULE_COMPOSITOR",
        "MODULE_COMPOSITOR_NULL",
    )
    disabled = (
        "FEATURE_SERVICE",
        "FEATURE_STEAMVR_PLUGIN",
        "FEATURE_SLAM",
        "MODULE_COMPOSITOR_MAIN",
        "MODULE_MONADO_GUI",
        "MODULE_MONADO_CLI",
        "MODULE_MERCURY_HANDTRACKING",
        "BUILD_DRIVER_SIMULATED",
        "BUILD_SAMPLES",
        "HAVE_SYSTEM_CJSON",
        "HAVE_OPENCV",
        "HAVE_SDL2",
        "HAVE_LIBUVC",
        "HAVE_FFMPEG",
        "HAVE_GST",
        "HAVE_OPENGL",
        "HAVE_OPENGLES",
        "HAVE_EGL",
        "HAVE_WAYLAND",
        "HAVE_XCB",
        "HAVE_XLIB",
        "HAVE_XRANDR",
        "HAVE_SYSTEMD",
        "FEATURE_TRACING",
    )
    flags = "-O2 -g0 -fno-ident -ffile-prefix-map=/src=monado -ffile-prefix-map=/build=generated"
    _run(
        prefix,
        "cmake",
        "-S",
        "/src",
        "-B",
        "/build",
        "-G",
        "Ninja",
        "-DCMAKE_BUILD_TYPE=None",
        "-DCMAKE_INSTALL_PREFIX=/usr",
        "-DCMAKE_INSTALL_LIBDIR=lib",
        f"-DCMAKE_C_FLAGS={flags}",
        f"-DCMAKE_CXX_FLAGS={flags}",
        "-DCMAKE_MODULE_LINKER_FLAGS=-Wl,--as-needed,-z,relro,-z,now,--build-id=sha1",
        "-DBUILD_TESTING=OFF",
        *(f"-DXRT_{name}=ON" for name in enabled),
        *(f"-DXRT_{name}=OFF" for name in disabled),
        *recipe._disabled_driver_cmake_flags(src / "CMakeLists.txt"),
    )
    tag = (build / "src/xrt/auxiliary/util/u_git_tag.c").read_text()
    config = (build / "src/xrt/include/xrt/xrt_config_build.h").read_text().splitlines()
    if (
        f'#define GIT_DESC "{TAG}"' not in tag.splitlines()
        or not all(
            f"#define XRT_{option}" in config
            for option in (
                "FEATURE_IPC_CLIENT",
                "MODULE_IPC",
                "FEATURE_CLIENT_WITHOUT_SERVICE",
                "FEATURE_OPENXR",
                "FEATURE_OPENXR_HEADLESS",
            )
        )
        or "#define XRT_FEATURE_SERVICE" in config
    ):
        raise DriverSmokeError(
            "Unexpected generated Monado identity or IPC configuration"
        )
    _run(
        prefix,
        "cmake",
        "--build",
        "/build",
        "--target",
        "openxr_monado",
        "-j",
        "4",
        timeout=600,
    )
    protocol = build / "src/xrt/ipc/ipc_protocol_generated.h"
    if hashlib.sha256(protocol.read_bytes()).hexdigest() != PROTOCOL_SHA:
        raise DriverSmokeError("Unexpected generated IPC protocol")
    candidate = build / "src/xrt/targets/openxr" / CLIENT
    _run(prefix, "strip", "--strip-unneeded", f"/build/{candidate.relative_to(build)}")
    return candidate


def _verified_client(candidate: Path) -> bytes:
    data = recipe._verify_pinned_tarball(
        candidate, expected_bytes=SIZE, expected_sha256=SHA256, label=CLIENT
    )
    if (
        data[:6] != b"\x7fELF\x02\x01"
        or data[16:20] != b"\x03\x00\x3e\x00"
        or _extract_elf_build_id_bytes(data) != BUILD_ID
        or b"\0v25.1.0\0" not in data
        or b"monado_comp_ipc\0" not in data
    ):
        raise DriverSmokeError("Expected the pinned x86-64 IPC module")
    dynamic = _run([], "/usr/bin/readelf", "-d", str(candidate)).decode()
    needed = set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", dynamic))
    if needed != NEEDED or re.search(r"\((?:RPATH|RUNPATH)\)", dynamic):
        raise DriverSmokeError("Unexpected runtime search path or dependencies")
    symbols = _run([], "/usr/bin/nm", "-D", "--defined-only", str(candidate))
    if b" T xrNegotiateLoaderRuntimeInterface@@OPENXR\n" not in symbols:
        raise DriverSmokeError("Missing OpenXR negotiation entry point")
    return data


def reproduce(
    *,
    checkout: Path,
    monado_tarball: Path,
    overpressure_tarball: Path,
    work_dir: Path,
    output: Path,
) -> dict[str, object]:
    protected = [checkout, monado_tarball, overpressure_tarball]
    work = _validate_work_dir(work_dir, [*protected, output])
    dest = recipe._validate_output_path(output, [*protected, work])
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        candidate = _build(Path(tmp), checkout, monado_tarball, overpressure_tarball)
        data = _verified_client(candidate)
        with dest.open("xb") as stream:
            stream.write(data)
        dest.chmod(0o444)
    return {
        "passed": True,
        "output": str(dest),
        "bytes": SIZE,
        "sha256": SHA256,
        "build_id": BUILD_ID,
        "needed": sorted(NEEDED),
        "git_describe": TAG,
        "monado_commit": recipe.MONADO_COMMIT,
        "overpressure_commit": recipe.OVERPRESSURE_COMMIT,
        "ipc_protocol_sha256": PROTOCOL_SHA,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in (
        "checkout",
        "monado-tarball",
        "overpressure-tarball",
        "work-dir",
        "output",
    ):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = reproduce(
            checkout=args.checkout,
            monado_tarball=args.monado_tarball,
            overpressure_tarball=args.overpressure_tarball,
            work_dir=args.work_dir,
            output=args.output,
        )
    except (
        OSError,
        DriverSmokeError,
        subprocess.TimeoutExpired,
        tarfile.TarError,
    ) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}))
        return 1
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
