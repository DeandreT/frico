# SPDX-License-Identifier: MIT
"""Opt-in Gamescope/Xwayland proof on the curated ARM64 user-service boot."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import gzip
import hashlib
import importlib
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
from typing import Final, Literal, TypedDict

from ._static_elf import (
    StaticElfRefusal,
    StaticElfUnavailable,
    verify_static_aarch64_elf,
)
from ._stream_digest import sha256_stream
from ._user_gamescope_packages import graphics_entries, verify_graphics_readback
from .curated_boot_driver import (
    _DEFAULT_BOOT_TIMEOUT,
    _GUEST_RUSTFLAGS,
    _build_trusted_guest_artifacts,
    _default_runner,
    _run_curated_boot,
    assemble_curated_boot_initramfs,
    verify_guest_source_bundle,
)
from .curated_boot_fixture import (
    CuratedFixtureSelection,
    FixtureError,
    _ensure_repo_packages,
    prepare_curated_fixture,
)
from .curated_boot_user_services import collect_user_service_payload
from .guest_compose import ComposeError
from .guest_compose_btrfs import private_work_dir
from .guest_gamescope import REPO, Initrd, SmokeError, decode_png_rgba

POLICY = "foss-compose-user-graphics-v1"
PREFIX = "user-graphics"
FRAME_LIMIT = 48 * 1024
HOST_RUSTFLAGS = "-Zthreads=4 -Clink-arg=-fuse-ld=mold"
_ELF_LIMIT = 2 * 1024 * 1024
_FRAME_VERIFIER_FAILURE_CODE: Final = 1
_UNEXPECTED_GRAPHICS_MARKERS: Final[tuple[bytes, ...]] = (
    b"FRICO_USER_XR",
    b"FRICO_USER_AUDIO",
    b"FRICO_USER_AV",
)

_FrameVerdictDetail = Literal[
    "graphics_frame_size",
    "graphics_frame_alpha",
    "graphics_background",
    "graphics_repaint",
]

_FRAME_VERDICT_DETAILS: Final[dict[bytes, _FrameVerdictDetail]] = {
    b"graphics_frame_size\n": "graphics_frame_size",
    b"graphics_frame_alpha\n": "graphics_frame_alpha",
    b"graphics_background\n": "graphics_background",
    b"graphics_repaint\n": "graphics_repaint",
}
_MAX_VERDICT_DETAIL_BYTES: Final = max(len(raw) for raw in _FRAME_VERDICT_DETAILS)


class _FrameVerdictError(SmokeError):
    """Fixed `graphics_frame_verdict` refusal with an optional allowlisted detail."""

    def __init__(self, detail: _FrameVerdictDetail | None = None) -> None:
        super().__init__("graphics_frame_verdict")
        self.detail: _FrameVerdictDetail | None = detail


def _frame_verdict_detail(
    result: subprocess.CompletedProcess[bytes],
) -> _FrameVerdictDetail | None:
    if (
        result.returncode != _FRAME_VERIFIER_FAILURE_CODE
        or result.stderr != b""
        or len(result.stdout) > _MAX_VERDICT_DETAIL_BYTES
    ):
        return None
    return _FRAME_VERDICT_DETAILS.get(result.stdout)


class _Frames(TypedDict):
    before_sha256: str
    after_sha256: str
    background_pixels: int
    repainted_pixels: int


def _build(work: Path, *, arm64: bool) -> Path:
    manifest = REPO / "vm/guest-user-gamescope/Cargo.toml"
    target = work / ("arm64" if arm64 else "host")
    base_env = {
        "LC_ALL": "C",
        "PATH": "/usr/bin",
        "HOME": str(work),
        "TMPDIR": str(work),
        "CARGO_HOME": os.environ.get("CARGO_HOME") or str(Path.home() / ".cargo"),
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME") or str(Path.home() / ".rustup"),
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_NET_OFFLINE": "true",
        "RUSTFLAGS": f"{_GUEST_RUSTFLAGS} -Zthreads=4" if arm64 else HOST_RUSTFLAGS,
    }
    command = [
        "/usr/bin/cargo",
        "+nightly",
        "build",
        "--offline",
        "--locked",
        "--release",
        "--jobs",
        "4",
        "--manifest-path",
        str(manifest),
        "--target-dir",
        str(target),
    ]
    if arm64:
        command.extend(
            (
                "--target",
                "aarch64-unknown-linux-musl",
                "--bin",
                "user-gamescope-client",
                "--bin",
                "user-gamescope-exec",
            )
        )
        target /= "aarch64-unknown-linux-musl"
    else:
        command.extend(("--bin", "user-gamescope-frames"))
    subprocess.run(
        command,
        cwd=REPO,
        env=base_env,
        timeout=90,
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return target / "release"


def _elf(folder: Path, name: str) -> bytes:
    with (folder / name).open("rb") as file:
        raw = file.read(_ELF_LIMIT + 1)
    verify_static_aarch64_elf("exec_2m", raw)
    return raw


def _graphics_archive(
    output: Path,
    inputs: Path,
    client: bytes,
    launcher: bytes,
    witness: bytes,
) -> str:
    """Build the independent gzip/newc member for the pinned graphics subtree."""
    rows: list[str] = []
    with (
        output.open("xb") as image,
        gzip.GzipFile(
            filename="", mode="wb", fileobj=image, compresslevel=3, mtime=0
        ) as member,
    ):
        initrd = Initrd(member)
        initrd.file("boot-user-graphics", f"{POLICY}\n".encode(), 0o400)
        initrd.file(f"{PREFIX}/bin/client", client, 0o755)
        initrd.file(f"{PREFIX}/bin/dispatch", launcher, 0o755)
        initrd.file(f"{PREFIX}/bin/session", witness, 0o755)
        for role in (
            "gamescope",
            "gamescopectl",
            "gamescopereaper",
            "Xwayland",
            "xkbcomp",
        ):
            name = f"bin/{role}"
            initrd.put(
                f"{PREFIX}/{name}",
                stat.S_IFLNK | 0o777,
                BytesIO(b"dispatch"),
                len(b"dispatch"),
            )
            rows.append(f"{name}\tl\t0777\tdispatch\n")
        for name, data in (
            ("client", client),
            ("dispatch", launcher),
            ("session", witness),
        ):
            rows.append(
                f"bin/{name}\tf\t0755\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\n"
            )
        for entry in graphics_entries(inputs, output.parent):
            initrd.put(
                f"{PREFIX}/{entry.path}",
                entry.mode,
                BytesIO(entry.data),
                len(entry.data),
            )
            if stat.S_ISLNK(entry.mode):
                rows.append(f"{entry.path}\tl\t0777\t{entry.data.decode()}\n")
            else:
                sha = hashlib.sha256(entry.data).hexdigest()
                rows.append(
                    f"{entry.path}\tf\t{entry.mode & 0o7777:04o}\t{len(entry.data)}\t{sha}\n"
                )
        rows.extend(
            f"{name.removeprefix(PREFIX + '/')}\td\t0755\n"
            for name, mode in initrd.entries.items()
            if name.startswith(PREFIX + "/") and stat.S_ISDIR(mode)
        )
        manifest = "".join(sorted(rows)).encode()
        initrd.file("user-graphics-manifest", manifest, 0o400)
        initrd.put("TRAILER!!!", 0)
    output.chmod(0o400)
    return hashlib.sha256(manifest).hexdigest()


def _read_frames(
    console: bytes,
    *,
    nonce: str,
    manifest: str,
    verifier: Path | int,
) -> _Frames:
    lines = console.splitlines()
    prefix = f"FRICO_USER_GRAPHICS {nonce} {POLICY} ".encode()
    headers = [
        i for i, line in enumerate(lines) if line.startswith(b"FRICO_USER_GRAPHICS ")
    ]
    if len(headers) != 1:
        raise SmokeError("graphics_evidence")
    start = index = headers[0]
    parts = lines[index].split(b" ")
    if (
        len(parts) != 5
        or not lines[index].startswith(prefix)
        or parts[4] != manifest.encode()
        or f"FRICO_COMPOSE_BOOT {nonce} handoff ".encode() + parts[3]
        not in lines[:index]
    ):
        raise SmokeError("graphics_context")
    raw_frames = []
    pins = []
    for _ in range(2):
        index += 1
        if index >= len(lines):
            raise SmokeError("graphics_evidence")
        fields = lines[index].split(b" ")
        if (
            len(fields) != 3
            or fields[0] != b"FRICO_USER_GRAPHICS_FRAME"
            or not fields[1].isdigit()
            or len(fields[1]) > 5
        ):
            raise SmokeError("graphics_evidence")
        size = int(fields[1])
        if not 0 < size <= FRAME_LIMIT or fields[1] != str(size).encode():
            raise SmokeError("graphics_evidence")
        rows = (size + 63) // 64
        index += 1
        packet = lines[index : index + rows]
        if not packet or any(len(line) != 128 for line in packet[:-1]):
            raise SmokeError("graphics_evidence")
        encoded = b"".join(packet)
        index += rows
        if (
            index >= len(lines)
            or lines[index] != b"FRICO_USER_GRAPHICS_END"
            or len(encoded) != 2 * size
        ):
            raise SmokeError("graphics_evidence")
        try:
            image = bytes.fromhex(encoded.decode("ascii"))
        except ValueError:
            raise SmokeError("graphics_evidence") from None
        pin = hashlib.sha256(image).hexdigest()
        if image.hex().encode() != encoded or pin.encode() != fields[2]:
            raise SmokeError("graphics_evidence")
        try:
            rgba = decode_png_rgba(image, (320, 240))
        except ImportError:
            raise SmokeError("missing_pillow") from None
        raw_frames.append(rgba.tobytes())
        pins.append(pin)
    if any(
        line.startswith(b"FRICO_USER_GRAPHICS")
        for line in (*lines[:start], *lines[index + 1 :])
    ):
        raise SmokeError("graphics_evidence")
    if (
        f"FRICO_COMPOSE_BOOT {nonce} pass ".encode() + parts[3]
        not in lines[index + 1 :]
    ):
        raise SmokeError("graphics_context")
    verifier_path = (
        f"/proc/self/fd/{verifier}" if isinstance(verifier, int) else verifier
    )
    result = subprocess.run(
        [verifier_path],
        input=b"".join(raw_frames),
        capture_output=True,
        check=False,
        timeout=5,
        pass_fds=(verifier,) if isinstance(verifier, int) else (),
        env={"LC_ALL": "C"},
    )
    counts = result.stdout.strip().split()
    if (
        result.returncode
        or result.stderr
        or len(counts) != 2
        or not all(n.isdigit() for n in counts)
    ):
        raise _FrameVerdictError(_frame_verdict_detail(result))
    return {
        "before_sha256": pins[0],
        "after_sha256": pins[1],
        "background_pixels": int(counts[0]),
        "repainted_pixels": int(counts[1]),
    }


def _check_graphics_only_console(console: bytes) -> None:
    if any(
        marker in line
        for line in console.splitlines()
        for marker in _UNEXPECTED_GRAPHICS_MARKERS
    ):
        raise SmokeError("graphics_evidence")


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_repo_packages()
    from frico_system.package_projection import ArchiveError

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--packages", type=Path, required=True)
    parser.add_argument("--user-service-packages", type=Path, required=True)
    parser.add_argument("--gamescope-packages", type=Path, required=True)
    parser.add_argument("--kernel-gzip", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    report: dict[str, object] = {"passed": False, "graphics_protocol": POLICY}
    try:
        importlib.import_module("PIL.Image")
    except ImportError:
        report["error"] = "missing_pillow"
        print(json.dumps(report, sort_keys=True))
        return 1
    try:
        work = private_work_dir(args.work_dir)
        verify_guest_source_bundle()
        with TemporaryDirectory(prefix="curated-graphics-", dir=work) as temp:
            scratch = Path(temp)
            arm64 = _build(scratch, arm64=True)
            client = _elf(arm64, "user-gamescope-client")
            launcher = _elf(arm64, "user-gamescope-exec")
            verifier = _build(scratch, arm64=False) / "user-gamescope-frames"
            payload = collect_user_service_payload(args.user_service_packages)
            raw_console, manifest, challenge = b"", "", ""
            fragment = scratch / "graphics.cpio.gz"

            def pin_graphics(witness: bytes) -> str:
                nonlocal manifest
                manifest = _graphics_archive(
                    fragment, args.gamescope_packages, client, launcher, witness
                )
                return manifest

            def assemble(
                selection: CuratedFixtureSelection,
                init: bytes,
                witness: bytes,
                nonce: str,
                output: Path,
            ) -> str:
                nonlocal challenge
                challenge = nonce
                base = output.with_name("base.cpio.gz")
                assemble_curated_boot_initramfs(
                    selection,
                    init_elf=init,
                    witness_elf=witness,
                    nonce=nonce,
                    output=base,
                    include_boot_services=True,
                    user_service_payload=payload,
                )
                with output.open("xb") as combined:
                    for archive in (base, fragment):
                        with archive.open("rb") as stream:
                            shutil.copyfileobj(stream, combined)
                output.chmod(0o400)
                with output.open("rb") as image:
                    return sha256_stream(image)

            def run(
                command: list[str], fd: int, cwd: Path, timeout: int
            ) -> tuple[int | None, str | None, bytes]:
                nonlocal raw_console
                outcome = _default_runner(command, fd, cwd, timeout)
                raw_console = outcome[2]
                return outcome

            with prepare_curated_fixture(
                packages=args.packages, work_dir=work
            ) as lease:
                boot = _run_curated_boot(
                    lease=lease,
                    kernel_gzip=args.kernel_gzip,
                    work_dir=work,
                    artifacts_builder=lambda selection, tmp: (
                        _build_trusted_guest_artifacts(
                            selection, scratch=tmp, user_graphics_manifest=pin_graphics
                        )
                    ),
                    timeout=_DEFAULT_BOOT_TIMEOUT,
                    runner=run,
                    initramfs_builder=assemble,
                    include_boot_services=True,
                    user_service_payload=payload,
                    user_graphics=True,
                )
            report["boot"] = boot
            if boot["passed"]:
                _check_graphics_only_console(raw_console)
                frames = _read_frames(
                    raw_console, nonce=challenge, manifest=manifest, verifier=verifier
                )
                verify_graphics_readback(args.gamescope_packages)
                report["frames"] = frames
                report["graphics_manifest_sha256"] = manifest
                report["graphics_inputs_unchanged"] = True
                report["passed"] = True
    except FixtureError as exc:
        report["error"] = exc.code
    except SmokeError as exc:
        report["error"] = str(exc)
        if isinstance(exc, _FrameVerdictError) and exc.detail is not None:
            report["error_detail"] = exc.detail
    except (
        ArchiveError,
        ComposeError,
        OSError,
        StaticElfRefusal,
        StaticElfUnavailable,
        subprocess.SubprocessError,
    ):
        report["error"] = "graphics_fixture"
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
