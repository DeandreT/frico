# SPDX-License-Identifier: MIT
"""Verify visible stereo through stock ARM64 Monado, Xwayland and Gamescope."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any

from . import guest_gamescope as gfx
from . import guest_xr
from .guest_compose import ComposeError, directory, regular_at, stamp
from .guest_xr_visible_evidence import pillow, qualify
from .initramfs import MAX_DECOMPRESSED_TAR_BYTES
from .manifest import (
    ManifestError,
    load_manifest,
    sha256_file,
    validate_aarch64_elf_bytes,
)

REPO = gfx.REPO
MIB = gfx.MIB
BASE_TREE = "8599d5a04e591ff532419e63bbeffc0a1909c4199a5145fd35a62aa38589b0e0"
TARGET_TREE = "aa6cb2f533ec53ddc663ff2ccefefe5febefb81d1b0fb975b0f59da015a044d8"
BASE_EPOCH = 1796973319
TARGET_FILES = (
    "usr/bin/monado-service",
    "usr/lib/libopenxr_monado.so",
    "usr/share/openxr/1/openxr_monado.json",
)
SCRIPTS = Path(__file__).parent
SUPERVISOR_CRATE = REPO / "vm/guest-xr-visible"
SUPERVISOR_TARGET = "aarch64-unknown-linux-musl"
MAX_SUPERVISOR_BYTES = 2 * MIB
SUPERVISOR_BUILD_TIMEOUT = 90
UID_DB = (
    b"root:x:0:0:root:/run:/bin/bash\nfricogfx:x:12345:992:Guest:/run/xr:/bin/bash\n"
)
GROUP_DB = b"root:x:0:\nkvm:x:992:fricogfx\n"
require = gfx.require
SmokeError = gfx.SmokeError


def project_module(name: str, path: str) -> ModuleType:
    sys.path.insert(0, str(REPO / path))
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return importlib.import_module(name)
    finally:
        sys.dont_write_bytecode = previous
        sys.path.pop(0)


def pinned_base(path: Path) -> dict[str, Any]:
    base = project_module("frico_system_base", "system/base/src")
    with directory(path) as fd:
        verified = base.verify_clean_base(path)
        with regular_at(fd, "manifest.json", failure="invalid_base_manifest") as file:
            raw = file.read(8 * MIB + 1)
    require(
        len(raw) <= 8 * MIB and gfx.sha256(raw) == verified.get("manifest_sha256"),
        "base_manifest_changed",
    )
    require(
        verified.get("verified") is True
        and verified.get("profile") == "pico4-runtime"
        and verified.get("shipped_provenance_checked") is True
        and verified.get("base_tree_sha256") == BASE_TREE,
        "base_provenance",
    )
    record: dict[str, Any] = json.loads(raw)
    require(record["source_date_epoch"] == BASE_EPOCH, "base_epoch")
    return record


def member_identity(
    record: dict[str, Any], resolve: Callable[[str, str], str]
) -> tuple[str, tuple[str, int, Any]]:
    key = "/" + record["path"].lstrip("/")
    kind = record["kind"]
    if kind == "symlink":
        content: Any = resolve(key, record["linkname"])
    elif kind == "file":
        content = (record["sha256"], record.get("size", record.get("size_bytes")))
    else:
        require(kind == "dir", "base_member_type")
        content = None
    return key, (kind, int(record["mode"], 8), content)


def compare_private_base(
    reference: list[dict[str, Any]], materialized: list[dict[str, Any]]
) -> None:
    vfs = project_module("frico_system.vfs", "system/src")
    expected = dict(
        member_identity(row, vfs.resolve_virtual_symlink) for row in reference
    )
    actual = dict(
        member_identity(row, vfs.resolve_virtual_symlink) for row in materialized
    )
    require(
        len(expected) == len(reference)
        and len(actual) == len(materialized)
        and expected == actual,
        "assembled_base_differs",
    )
    for path in (
        "/usr/lib/libopenxr_loader.so.1.1.53",
        "/usr/lib/libvulkan.so.1.4.328",
    ):
        require(
            actual.get(path, ("", 0, (None,)))[2][0] == guest_xr.DISK_RUNTIME[path],
            "native_loader_provenance",
        )


def assemble_private_base(
    path: Path, guest: Path, reference: dict[str, Any]
) -> tuple[int, str]:
    system = project_module("frico_system.assembler", "system/src")
    ext4 = project_module("frico_system.ext4", "system/src")
    tools = ext4.discover_e2fs_tools(
        **{
            name: Path(gfx.trusted_tool(name))
            for name in ("mke2fs", "e2fsck", "debugfs")
        }
    )
    require(not tools.is_android_fork, "host_e2fsprogs")
    # No supplied ext4, overlays, mounts, or systemd startup. Compare the
    # materialized private image to the independently pinned reference tree.
    image = guest / "pico4-runtime.ext4"
    result = system.assemble_ext4(
        system.AssemblyConfig(
            name="frico-visible-xr",
            volume_label="frico-xr-base",
            layout="usr-merge",
            source_date_epoch=BASE_EPOCH,
            embed_manifest=False,
            ensure_runtime_dirs=False,
            journal_mib=0,
            require_aarch64_elf=True,
            base_dir=system.DirectoryLayerSpec(path / "base", layer_kind="base_dir"),
        ),
        image,
        work_dir=guest.parent,
        check_all_bytes=True,
        tools=tools,
    )
    require(result["verification"]["verified"] is True, "assembled_base_verification")
    compare_private_base(reference["entries"], result["entries"])
    return sha256_file(image)


def pinned_target(path: Path) -> dict[str, bytes]:
    verifier = project_module("frico_target.verifier", "target/src")
    report = verifier.verify_staged_target(
        path, expected_tree_sha256=TARGET_TREE, validate_xr=False
    )
    require(report.get("verified") is True, "target_provenance")
    result: dict[str, bytes] = {}
    for member in TARGET_FILES:
        dest = path / "overlay" / member
        with (
            directory(dest.parent) as fd,
            regular_at(fd, dest.name, failure="target_member") as stream,
        ):
            before = stamp(stream)
            data = stream.read(4 * MIB + 1)
            require(stamp(stream) == before and len(data) <= 4 * MIB, "target_member")
        require(
            gfx.sha256(data) == guest_xr.DISK_RUNTIME[f"/{member}"],
            "target_member_digest",
        )
        result[member] = data
    return result


def client_bytes(scratch: Path, stereo: ModuleType) -> bytes:
    # This private build alone enables progress publication to the guest supervisor.
    client = scratch / "stereo-client"
    try:
        stereo.compile_stereo_frame_client(
            client, work_dir=scratch, timeout_seconds=90, visible_capture=True
        )
    except (OSError, RuntimeError):
        raise SmokeError("compile_client") from None
    with client.open("rb") as stream:
        data = stream.read(2 * MIB + 1)
    require(len(data) <= 2 * MIB, "client_size")
    validate_aarch64_elf_bytes(data, "stereo client")
    return data


def validate_supervisor_elf(data: bytes) -> None:
    try:
        validate_aarch64_elf_bytes(data, "visible XR supervisor")
    except ManifestError as exc:
        raise SmokeError("supervisor_not_static_aarch64") from exc
    require(64 <= len(data) <= MAX_SUPERVISOR_BYTES, "supervisor_not_static_aarch64")
    (elf_type,) = struct.unpack_from("<H", data, 16)
    entry, phoff = struct.unpack_from("<QQ", data, 24)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    require(
        elf_type == 2
        and entry != 0
        and entry % 4 == 0
        and phentsize == 56
        and 0 < phnum <= 32
        and phoff >= 64
        and phoff + phentsize * phnum <= len(data),
        "supervisor_not_static_aarch64",
    )
    executable_entry = False
    for index in range(phnum):
        kind, flags, offset, vaddr, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + index * phentsize
        )
        require(kind not in (2, 3), "supervisor_not_static_aarch64")
        if kind == 1:
            require(
                offset + filesz <= len(data) and filesz <= memsz,
                "supervisor_not_static_aarch64",
            )
            executable_entry |= bool(
                flags & 1 and vaddr <= entry and entry + 4 <= vaddr + filesz
            )
    require(executable_entry, "supervisor_not_static_aarch64")


def _system_rust_tool(name: str) -> str:
    """Resolve a /usr/bin Rust proxy without dereferencing rustup symlinks."""
    tool = shutil.which(name, path="/usr/bin:/bin")
    require(
        tool is not None and Path(tool).resolve().is_relative_to("/usr/bin"),
        "compile_supervisor",
    )
    assert tool is not None
    return tool


def supervisor_bytes(scratch: Path) -> bytes:
    """Compile the locked static ARM64 visible-XR supervisor offline."""
    cargo = _system_rust_tool("cargo")
    rustc = _system_rust_tool("rustc")
    manifest = (SUPERVISOR_CRATE / "Cargo.toml").resolve()
    lockfile = (SUPERVISOR_CRATE / "Cargo.lock").resolve()
    require(manifest.is_file() and lockfile.is_file(), "compile_supervisor")
    try:
        account_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError:
        raise SmokeError("compile_supervisor") from None

    with tempfile.TemporaryDirectory(
        prefix="guest-xr-visible-", dir=scratch.resolve(strict=True)
    ) as temp:
        build = Path(temp)
        cargo_home = build / "cargo"
        cargo_home.mkdir(mode=0o700)
        cache = account_home / ".cargo/registry"
        require(cache.is_dir(), "compile_supervisor")
        (cargo_home / "registry").symlink_to(cache, target_is_directory=True)
        target_dir = build / "target"
        env = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "HOME": str(build),
            "TMPDIR": str(build),
            "CARGO_HOME": str(cargo_home),
            "RUSTUP_HOME": str(account_home / ".rustup"),
            "RUSTUP_AUTO_INSTALL": "0",
            "CARGO_NET_OFFLINE": "true",
            "RUSTC": rustc,
            "RUSTC_WRAPPER": "",
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER": "rust-lld",
            "RUSTFLAGS": (
                "-Zthreads=4 -Clinker-flavor=ld.lld "
                "-Ctarget-feature=+crt-static -Crelocation-model=static "
                f"--remap-path-prefix={SUPERVISOR_CRATE.resolve()}=/src "
                f"--remap-path-prefix={build}=/tmp"
            ),
        }
        cmd = [
            cargo,
            "+nightly",
            "build",
            "--release",
            "--locked",
            "--offline",
            "--manifest-path",
            str(manifest),
            "--target-dir",
            str(target_dir),
            "--target",
            SUPERVISOR_TARGET,
            "--bin",
            "guest-xr-visible",
            "-j",
            "4",
        ]
        deadline = time.monotonic() + SUPERVISOR_BUILD_TIMEOUT
        with subprocess.Popen(
            cmd,
            cwd=build,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as proc:
            try:
                remaining = max(0.0, deadline - time.monotonic())
                rc = proc.wait(timeout=remaining)
            except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
                gfx._terminate_process_group(proc)
                if isinstance(exc, KeyboardInterrupt):
                    raise
                raise SmokeError("compile_supervisor") from None
        require(rc == 0, "compile_supervisor")
        artifact = target_dir / SUPERVISOR_TARGET / "release/guest-xr-visible"
        try:
            fd = os.open(
                artifact, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            )
        except OSError:
            raise SmokeError("compile_supervisor") from None
        with os.fdopen(fd, "rb") as stream:
            require(
                stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "compile_supervisor"
            )
            data = stream.read(MAX_SUPERVISOR_BYTES + 1)
    require(len(data) <= MAX_SUPERVISOR_BYTES, "supervisor_size")
    validate_supervisor_elf(data)
    return data


def decompress_holo(path: Path) -> bytes:
    require(path.name.endswith(".pkg.tar.zst"), "holo_archive_format")
    return gfx.decompress_zstd(path, limit=MAX_DECOMPRESSED_TAR_BYTES)


def add_xr_payload(
    layer: gfx.Initrd,
    scratch: Path,
    stock_target: dict[str, bytes],
    stereo: ModuleType,
    supervisor: bytes,
) -> None:
    software, _ = guest_xr._lavapipe_payload(
        scratch / "holo", decompress=decompress_holo, private_inputs=True
    )
    client = client_bytes(scratch, stereo)
    original_size = layer.size
    layer.file("target/opt/xr-run", supervisor, 0o755)
    layer.file(
        "target/opt/xr-inspect.py",
        (SCRIPTS / "guest_xr_visible_x11.py").read_bytes(),
        0o755,
    )
    for name in ("run", "tmp/.X11-unix", "dev", "proc", "sys"):
        layer.put("target/" + name, stat.S_IFDIR | 0o755)
    layer.file("target/etc/passwd", UID_DB)
    layer.file("target/etc/group", GROUP_DB)
    layer.file("target/opt/xr-client", client, 0o755)
    hashes = dict(guest_xr.DISK_RUNTIME)
    hashes["/opt/xr-client"] = gfx.sha256(client)
    hashes["/opt/xr-run"] = gfx.sha256(supervisor)
    for path, data in stock_target.items():
        layer.file(
            "target/" + path, data, 0o755 if path.startswith("usr/bin/") else 0o644
        )
    for entry in software:
        if entry.path.endswith(".json"):
            metadata = json.loads(entry.data)
            metadata["ICD"]["library_path"] = "/opt/lvp/libvulkan_lvp.so"
            name, data = "/opt/lvp/icd.json", json.dumps(metadata).encode()
        else:
            name, data = "/opt/lvp/" + Path(entry.path).name, entry.data
        layer.put("target" + name, stat.S_IFREG | 0o644, io.BytesIO(data), len(data))
        hashes[name] = gfx.sha256(data)
    layer.file(
        "target/opt/xr-sha256",
        "".join(f"{sha}  {name}\n" for name, sha in hashes.items()).encode(),
    )
    require(layer.size - original_size <= 224 * MIB, "xr_payload_size")


def source_pins() -> tuple[
    dict[str, Any], list[dict[str, Any]], Any, dict[str, Any], list[dict[str, Any]]
]:
    pins = json.loads(gfx.PINS.read_bytes())
    stock = load_manifest()
    kernel = stock.select_kernel(pins["bootstrap"]["kernel_profile"])
    busy = next(p for p in stock.packages if p.name == pins["bootstrap"]["package"])
    pins["expected_members"]["usr/bin/busybox"] = stock.expected_member_digests[
        "usr/bin/busybox"
    ].sha256
    packages = pins["packages"]
    require(
        pins["schema_version"] == 1
        and len(packages) == 95
        and len({p["filename"] for p in packages}) == 95
        and all(
            any(p["name"] == name and p["version"] == version for p in packages)
            for name, version in gfx.VERSIONS.items()
        ),
        "gamescope_pins",
    )
    holo = json.loads(
        (REPO / "graphics/manifests/holo_core_arm64_lavapipe.json").read_bytes()
    )
    software = [p for p in holo["packages"] if p["name"] in guest_xr.LAVAPIPE_MEMBERS]
    require(len(software) == 6, "holo_pins")
    return (
        pins,
        packages,
        kernel,
        {
            "filename": busy.filename,
            "size": busy.size,
            "sha256": busy.sha256,
            "files": ["usr/bin/busybox"],
        },
        software,
    )


def copy_pins(path: Path, records: list[dict[str, Any]], dest: Path) -> None:
    with directory(path) as fd:
        for pin in records:
            gfx.verified_copy(
                fd, pin["filename"], pin["size"], pin["sha256"], dest / pin["filename"]
            )


def require_pins_unchanged(path: Path, records: list[dict[str, Any]]) -> None:
    with directory(path) as fd:
        for pin in records:
            with regular_at(fd, pin["filename"], failure="input_changed") as source:
                before = stamp(source)
                require(before[2] == pin["size"], "input_changed")
                checked = hashlib.sha256()
                for chunk in iter(lambda: source.read(MIB), b""):
                    checked.update(chunk)
                require(
                    stamp(source) == before and checked.hexdigest() == pin["sha256"],
                    "input_changed",
                )


def run(args: argparse.Namespace) -> dict[str, Any]:
    require(os.geteuid() != 0, "root_host")
    paths = (
        args.base,
        args.target,
        args.gamescope_inputs,
        args.holo_inputs,
        args.boot_inputs,
    )
    work = args.work_dir.absolute()
    require(
        not work.is_relative_to(REPO)
        and all(
            not (work.is_relative_to(p.absolute()) or p.absolute().is_relative_to(work))
            for p in paths
        ),
        "invalid_work_dir",
    )
    with directory(work) as fd:
        info = os.fstat(fd)
        space = os.fstatvfs(fd)
        require(
            info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "invalid_work_dir",
        )
        require(space.f_bavail * space.f_frsize >= 6 * 1024 * MIB, "scratch_space")
        reference = pinned_base(args.base)
        target = pinned_target(args.target)
        pins, packages, kernel, busybox, software = source_pins()
        boot = [
            busybox,
            {"filename": kernel.filename, "size": kernel.size, "sha256": kernel.sha256},
        ]
        records = packages + boot + software
        require(
            sum(pin["size"] for pin in records) <= gfx.MAX_INPUT_BYTES
            and not ({p["filename"] for p in packages} & {p["filename"] for p in boot}),
            "staged_input_limit",
        )
        stereo = guest_xr._stereo_helpers()
        with tempfile.TemporaryDirectory(prefix="frico-visible-xr-", dir=work) as tmp:
            scratch = Path(tmp)
            staged = (
                (args.gamescope_inputs, packages, "pinned"),
                (args.boot_inputs, boot, "pinned"),
                (args.holo_inputs, software, "holo"),
            )
            for path, recs, dest in staged:
                output = scratch / dest
                output.mkdir(mode=0o700, exist_ok=True)
                copy_pins(path, recs, output)
            supervisor = supervisor_bytes(scratch)
            scripts = {"init": supervisor, "guest-run": supervisor}
            guest = gfx.assemble(
                scratch,
                pins,
                packages + [busybox],
                kernel,
                guest_scripts=scripts,
                extend=lambda layer: add_xr_payload(
                    layer, scratch, target, stereo, supervisor
                ),
            )
            require(
                (guest / "initrd.gz").stat().st_size <= 384 * MIB,
                "compressed_initrd_size",
            )
            lower = assemble_private_base(args.base, guest, reference)
            command = gfx.qemu_command(guest) + [
                "-blockdev",
                "driver=file,filename=/input/pico4-runtime.ext4,node-name=base-file,read-only=on",
                "-blockdev",
                "driver=raw,file=base-file,node-name=base-raw,read-only=on",
                "-device",
                "nvme,id=nvme0,serial=frico-xr-base",
                "-device",
                "nvme-ns,drive=base-raw,bus=nvme0,nsid=1",
            ]
            try:
                rc, console = gfx.run_bounded(
                    command,
                    timeout=gfx.GUEST_TIMEOUT,
                    limit=gfx.MAX_CONSOLE_BYTES,
                    label="guest",
                )
            finally:
                require(
                    sha256_file(guest / "pico4-runtime.ext4") == lower,
                    "private_base_changed",
                )
                for path, recs, _ in staged:
                    require_pins_unchanged(path, recs)
                require(
                    pinned_base(args.base) == reference
                    and pinned_target(args.target) == target,
                    "frico_inputs_changed",
                )
            return qualify(rc, console, stereo)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "base",
        "target",
        "gamescope-inputs",
        "holo-inputs",
        "boot-inputs",
        "work-dir",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args(argv)
    result: dict[str, Any] = {
        "schema_version": 1,
        "passed": False,
        "hardware_tested": False,
        "flashable_image": False,
    }
    previous = signal.signal(
        signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT)
    )
    try:
        pillow()
        result.update(
            run(args),
            passed=True,
            base_tree_sha256=BASE_TREE,
            target_tree_sha256=TARGET_TREE,
            software_only=True,
            pinned_inputs_unchanged=True,
        )
    except SmokeError as exc:
        result["reason"] = str(exc)
    except KeyboardInterrupt:
        result["reason"] = "interrupted"
    except (
        OSError,
        EOFError,
        RuntimeError,
        ValueError,
        TypeError,
        KeyError,
        StopIteration,
        ComposeError,
        subprocess.SubprocessError,
    ):
        result["reason"] = "input_or_fixture_error"
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
