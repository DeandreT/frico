# SPDX-License-Identifier: MIT
"""Opt-in, offline stock Gamescope OpenVR refusal diagnostic."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import tempfile

from . import guest_gamescope as gfx
from .guest_compose import ComposeError, directory, regular_at, stamp
from .guest_gamescope import SmokeError, require
from .manifest import (
    DEFAULT_MANIFEST_PATH,
    KernelSpec,
    ManifestError,
    load_manifest,
    validate_aarch64_elf_bytes,
)
from .runner import RunnerError

GAMESCOPE_MANIFEST = "7f037c402de77aca0a2044fc933baabfb21b3c554b6afd8b457bb247f2c50ae7"
BOOT_MANIFEST = "7049e545913e6ca3c9ebcf0f67f37598b85d7eccddd55150f6442ee38e64cb52"
GAME = "ef7df024b74e5d22e8b61eee107a6ba5984b270012a0e6e87865387aa30b0426"
REGISTRY = "93975c1d0aadb1c988c8b85c15ec7b3df3e4319f232058ab12b1fe0409aab945"
SUPERVISOR = "052cde2a6190e82e1c69d5eb641fef43784acda166a3c6167707cb97c5a7ee23"
EMPTY = "c8d20819777f7d26181b95079e1f60cfaa10e16065c31d99b97cae1a9fa29200"
FACTORY = "e1d88addf12e2c8c9e06f72b442129c077e4fd91c026dd2bd32ea4852802a494"
CLIENT = "opt/steamvr/bin/linuxarm64/vrclient.so"
DECOY = "opt/decoy/bin/linux64/vrclient.so"
NO_EXPORT = "opt/no-export/bin/linuxarm64/vrclient.so"
CODES = (110, 100, 101, 102, 104, 105)


@dataclass(frozen=True)
class Helpers:
    supervisor: bytes
    factory: bytes
    empty: bytes


def library(parent: int, name: str, size: int, digest: str) -> bytes:
    with regular_at(parent, name, failure="invalid_helper") as stream:
        before = stamp(stream)
        info = os.fstat(stream.fileno())
        require(
            info.st_uid in (0, os.getuid())
            and not info.st_mode & 0o6022
            and info.st_nlink == 1
            and info.st_size == size,
            "invalid_helper",
        )
        data = stream.read(size + 1)
        require(
            stamp(stream) == before
            and len(data) == size
            and gfx.sha256(data) == digest,
            "helper_digest",
        )
    validate_aarch64_elf_bytes(data, name)
    require(data[16:18] == b"\x03\x00", "helper_type")
    return data


def read_helpers(path: Path) -> Helpers:
    supervisor = gfx.read_guest_run(path / "guest-openvr-reject", SUPERVISOR)
    with directory(path) as parent:
        factory = library(parent, "factory.so", 14800, FACTORY)
        empty = library(parent, "empty.so", 1664, EMPTY)
    return Helpers(supervisor, factory, empty)


def add_controls(layer: gfx.Initrd, tools: Helpers, nonce: str) -> None:
    # The correct runtime always exists, even in the missing-registry case.
    # A linux64 lookup in the decoy case would fail with 104 instead of 101.
    # Only the canonical linuxarm64 path ever contains the factory export.
    require(
        not any(p == "opt" or p.startswith("opt/") for p in layer.entries),
        "runtime_collision",
    )
    layer.put("opt/no-client/bin/linuxarm64", stat.S_IFDIR | 0o755)
    layer.file(CLIENT, tools.factory, 0o555)
    layer.file(DECOY, tools.empty, 0o555)
    layer.file(NO_EXPORT, tools.empty, 0o555)
    layer.file("probe/nonce", nonce.encode("ascii"), 0o444)
    layer.file(
        "probe/helpers.sha256",
        f"{SUPERVISOR}  /guest-run\n{FACTORY}  /{CLIENT}\n{EMPTY}  /{DECOY}\n{EMPTY}  /{NO_EXPORT}\n".encode(
            "ascii"
        ),
        0o444,
    )


def inputs() -> tuple[gfx._GamescopePins, list[gfx._PackageMembers], KernelSpec]:
    raw = gfx.PINS.read_bytes()
    require(gfx.sha256(raw) == GAMESCOPE_MANIFEST, "gamescope_manifest")
    require(
        gfx.sha256(DEFAULT_MANIFEST_PATH.read_bytes()) == BOOT_MANIFEST, "boot_manifest"
    )
    template = gfx.REPO / "xr/tests/fixtures/overpressure-2026.12.6/openvrpaths.vrpath"
    require(gfx.sha256(template.read_bytes()) == REGISTRY, "registry_template")
    pins: gfx._GamescopePins = json.loads(raw)
    require(pins["expected_members"]["usr/bin/gamescope"] == GAME, "game_pin")
    vm = load_manifest()
    kernel = vm.select_kernel(pins["bootstrap"]["kernel_profile"])
    box = next(p for p in vm.packages if p.name == pins["bootstrap"]["package"])
    pins["expected_members"]["usr/bin/busybox"] = vm.expected_member_digests[
        "usr/bin/busybox"
    ].sha256
    packages: list[gfx._PackageMembers] = [
        *pins["packages"],
        {
            "filename": box.filename,
            "size": box.size,
            "sha256": box.sha256,
            "files": ["usr/bin/busybox"],
        },
    ]
    require(
        len(packages) == len({p["filename"] for p in packages}) == 96, "package_count"
    )
    return pins, packages, kernel


def evaluate(code: int, console: bytes, nonce: str) -> None:
    require(code == 0, "guest_exit")
    require(re.fullmatch("[0-9a-f]{32}", nonce), "nonce")
    lines = console.replace(b"\r\n", b"\n").split(b"\n")
    protocol = [line for line in lines if line.startswith(b"FRICO_")]
    expected = [
        b"FRICO_KERNEL=7.2.0-pico4",
        b"FRICO_NO_NETWORK_OR_GPU=yes",
        b"FRICO_UDMABUF_NODE=0:992:660",
        b"FRICO_IDENTITY=12345:992:0000000000000000",
        b"FRICO_UDMABUF_RW=yes",
        f"FRICO_OPENVR_INPUTS={nonce}".encode(),
    ]
    for error in CODES:
        calls = "1 IVRClientCore_003" if error == 105 else "0 -"
        expected.append(f"FRICO_OPENVR_REJECT={nonce} {error} 1 {calls}".encode())
    expected.extend(
        [b"FRICO_OPENVR_REAPED=yes", b"FRICO_INIT_RESULT=0", b"FRICO_SHUTDOWN=poweroff"]
    )
    if protocol != expected:
        for line in protocol:
            failure = re.fullmatch(
                rb"FRICO_OPENVR_FAILURE=(110|100|101|102|104|105) (diagnostic|exit|factory_request|unexpected_factory|timeout|output_limit|drain|reap|cleanup|spawn)",
                line,
            )
            if failure:
                raise SmokeError(
                    "case_" + failure[1].decode() + "_" + failure[2].decode()
                )
        raise SmokeError("guest_protocol")
    tail = [line for line in lines[lines.index(expected[-1]) + 1 :] if line.strip()]
    require(
        tail and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", tail[-1]),
        "guest_shutdown",
    )


def unchanged(parent: int, files: list[gfx._ArchivePin]) -> None:
    for pin in files:
        with regular_at(parent, pin["filename"], failure="input_changed") as stream:
            before = stamp(stream)
            require(before[2] == pin["size"], "input_changed")
            digest = hashlib.sha256()
            remaining = pin["size"]
            while remaining:
                chunk = stream.read(min(remaining, gfx.MIB))
                require(chunk, "input_changed")
                remaining -= len(chunk)
                digest.update(chunk)
            require(
                stamp(stream) == before and digest.hexdigest() == pin["sha256"],
                "input_changed",
            )


def run(source: Path, helpers: Path, work: Path) -> None:
    require(os.geteuid() != 0, "root_host")
    source, helpers, work = source.absolute(), helpers.absolute(), work.absolute()
    require(
        not work.is_relative_to(gfx.REPO)
        and all(
            not (work.is_relative_to(p) or p.is_relative_to(work))
            for p in (source, helpers)
        ),
        "invalid_work_dir",
    )
    pins, packages, kernel = inputs()
    files: list[gfx._ArchivePin] = [
        *packages,
        {"filename": kernel.filename, "size": kernel.size, "sha256": kernel.sha256},
    ]
    require(sum(p["size"] for p in files) == 143088165, "input_size")
    tools = read_helpers(helpers)
    nonce = secrets.token_hex(16)
    with directory(work) as root, directory(source) as parent:
        st = os.fstat(root)
        require(
            st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "invalid_work_dir",
        )
        space = os.fstatvfs(root)
        require(space.f_bavail * space.f_frsize >= 2 * 1024 * gfx.MIB, "scratch_space")
        for name in ("bwrap", "qemu-system-aarch64", "zstd"):
            gfx.trusted_tool(name)
        with tempfile.TemporaryDirectory(prefix="openvr-reject-", dir=work) as tmp:
            scratch = Path(tmp)
            pinned = scratch / "pinned"
            pinned.mkdir(mode=0o700)
            for pin in files:
                name = pin["filename"]
                gfx.verified_copy(
                    parent, name, pin["size"], pin["sha256"], pinned / name
                )
            guest = gfx.assemble(
                scratch,
                pins,
                packages,
                kernel,
                guest_run=tools.supervisor,
                extend=lambda layer: add_controls(layer, tools, nonce),
            )
            try:
                code, console = gfx.run_bounded(
                    gfx.qemu_command(guest),
                    timeout=gfx.GUEST_TIMEOUT,
                    limit=gfx.MAX_CONSOLE_BYTES,
                    label="guest",
                )
            finally:
                unchanged(parent, files)
                require(read_helpers(helpers) == tools, "helpers_changed")
            evaluate(code, console, nonce)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--inputs-dir", type=Path, required=True)
    parser.add_argument("--helpers-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    result: dict[str, object] = {
        "schema_version": 1,
        "passed": False,
        "runtime_started": False,
        "hardware_tested": False,
    }
    previous = signal.signal(
        signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT)
    )
    try:
        run(args.inputs_dir, args.helpers_dir, args.work_dir)
        result.update(
            passed=True,
            expected_refusals=CODES,
            factory_calls=1,
            interface="IVRClientCore_003",
            client="/" + CLIENT,
            gamescope_sha256=GAME,
            registry_sha256=REGISTRY,
            inputs_unchanged=True,
            clean_shutdown=True,
        )
    except SmokeError as exc:
        result["reason"] = str(exc)
    except KeyboardInterrupt:
        result["reason"] = "interrupted"
    except (
        OSError,
        ComposeError,
        ManifestError,
        RunnerError,
        ValueError,
        KeyError,
        StopIteration,
        RuntimeError,
    ):
        result["reason"] = "input_or_fixture_error"
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
