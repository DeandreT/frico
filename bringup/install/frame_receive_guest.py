# SPDX-License-Identifier: MIT
"""Generated six-LUN proof for the receiver library and maintenance entry."""

import gzip
from pathlib import Path
import socket
import stat
import subprocess
from unittest.mock import patch

from frame_admission_guest import GEOMETRY, context, inputs
import frame_plan
import frame_sender
from frame_wire import TEST_KEY, Expected
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import installer
from installer import sha
from lun_guest import MIB
from state_spec import GUARD, StateSpec


def sender(work: Path, state: StateSpec) -> frame_sender.Sender:
    local = inputs("prefix", state)
    binding = local["frame.binding"]
    candidate = frame_plan.Candidate(
        binding[:32], Expected(4096, sha(b"C" * 4096), local["candidate.measurement"])
    )
    images = work / "images"
    images.mkdir(exist_ok=True)
    for name in (
        "geometry.txt",
        "installed.json",
        "boot.img",
        "recovery.img",
        "dtbo.img",
        "vbmeta.img",
    ):
        (images / name).touch()
    for name in ("boot.img", "state.spec", "initramfs.gz"):
        (work / name).touch()
    path = work / "selection"
    path.write_bytes(b"C" * 4096)
    pins = frame_plan.Predecessor(
        sha(GEOMETRY).hex(),
        sha(b"capture").hex(),
        sha(state.encode()).hex(),
        binding[64:96].hex(),
        binding[32:64].hex(),
        tuple((f"sd{letter}", i) for i, letter in enumerate("abcdef")),
        False,
    )
    # The small disk and 9 MiB prefix are synthetic verifier outputs outside
    # physical planner geometry. Keep the real file scan, encoding and sender.
    with (
        patch.object(
            frame_plan.measure, "paired_references", return_value=(GEOMETRY, b"", state)
        ),
        patch.object(
            frame_plan,
            "_binding",
            return_value=(sha(GEOMETRY), bytes.fromhex(state.identity), binding[32:]),
        ),
    ):
        return frame_sender.prepare(
            path,
            candidate,
            reviewed=local["frame.plan"],
            images=images,
            media=work,
            frame=work / "content/frame.btrfs",
            pins=pins,
        )


def exchange(
    work: Path,
    command: list[str],
    state: StateSpec,
    case: str,
    *,
    installer_entry: bool,
) -> None:
    deliver = sender(work, state)
    guest = command.copy()
    guest[guest.index("stdio")] = "file:console.log"
    guest.extend(
        [
            "-chardev",
            "stdio,id=wire,signal=off",
            "-device",
            "virtio-serial-pci",
            "-device",
            "virtconsole,chardev=wire",
        ]
    )
    original = installer.send
    claims = []

    def write(fd: int, data: bytes) -> None:
        if case == "auth":
            if len(data) == 32:
                data = bytes([data[0] ^ 1]) + data[1:]
            elif len(data) == 4096:
                return  # Send no candidate after a deliberately invalid tag.
        if case == "damage" and len(data) == 4096:
            data = b"!" + data[1:]
        if case == "ack" and data == b".":
            raise BrokenPipeError("withheld ACK")
        original(fd, data)

    host, peer = socket.socketpair()
    with (
        host,
        peer,
        subprocess.Popen(
            guest, cwd=work, stdin=peer.fileno(), stdout=peer.fileno()
        ) as vm,
    ):
        peer.close()
        host.setblocking(False)
        fd = host.fileno()
        try:
            if installer.read(fd, 6, 60) != b"READY\n":
                raise RuntimeError("receiver not ready")
            with patch.object(installer, "send", write):
                try:
                    outcome = deliver(
                        fd, TEST_KEY, before_write=lambda: claims.append(True)
                    )
                except frame_sender.AckUnconfirmed:
                    if case != "ack":
                        raise
                except EOFError:
                    if case not in ("auth", "damage", "linked"):
                        raise
                else:
                    if case != "ok" or outcome.plan_sha256 != sha(
                        inputs("prefix", state)["frame.plan"]
                    ):
                        raise RuntimeError("unexpected receipt")
            if vm.wait(timeout=45) or claims != [True]:
                raise RuntimeError("guest or attempt failed")
        finally:
            if vm.poll() is None:
                vm.kill()
            vm.wait()
            log = (work / "console.log").read_bytes()
            if installer_entry:
                expected = {
                    "auth": b"stopped: Frame Authentication: host authentication",
                    "damage": b"stopped: Frame Staging: Frame chunk digest",
                    "ack": b"stopped: Frame ReceiptOrAck:",
                    "ok": b"Frame receipt acknowledged",
                }[case]
                if (
                    expected not in log
                    or b"installer services retired" not in log
                    or (b"Frame receipt acknowledged" in log) != (case == "ok")
                ):
                    raise RuntimeError(log[-3072:])
            elif f"OFFLINE_PASS receive-{case}".encode() not in log:
                raise RuntimeError(log[-3072:])


def exercise_receiver(
    work: Path,
    command: list[str],
    base: bytes,
    state: StateSpec,
    files: dict[str, bytes],
    disks: dict[Path, bytearray],
    *,
    installer_entry: bool = False,
) -> None:
    from offline_guest import END, boot

    disk = work / "lun0.raw"
    seed = disk.read_bytes()
    image = work / "inspect.ext4"
    digest = inputs("prefix", state)["candidate.measurement"].hex()
    frame = f"frame-{digest}.btrfs"
    generation = f"state-{digest}"

    def debug(request: str, *, write: bool = False) -> bytes:
        return subprocess.check_output(
            ["debugfs", *(["-w"] if write else []), "-R", request, image],
            stderr=subprocess.PIPE,
        )

    def run(case: str, *, readonly: bool = False) -> None:
        before = disk.read_bytes()
        name = "receive-" + case
        if installer_entry:
            from frame_init_guest import records

            (work / "init.gz").write_bytes(base + records(state, case))
            exchange(work, command, state, case, installer_entry=True)
        elif readonly:
            boot(work, command, base + context(case, state), name)
        else:
            entry = CpioEntry("case", stat.S_IFREG | 0o400, name.encode())
            (work / "init.gz").write_bytes(
                base + context(case, state) + gzip.compress(encode_cpio_newc([entry]))
            )
            exchange(work, command, state, case, installer_entry=False)
        after = disk.read_bytes()
        if readonly and before != after:
            raise RuntimeError("refusal changed disk")
        if (
            after[:MIB] != seed[:MIB]
            or after[END:] != seed[END:]
            or after[END : END + len(GUARD)] != GUARD
        ):
            raise RuntimeError("GPT, guard or tail changed")
        if any(p.read_bytes() != data for p, data in disks.items() if p != disk):
            raise RuntimeError("sibling changed")
        if not readonly:
            image.write_bytes(after[MIB:END])
            subprocess.run(["e2fsck", "-fn", image], check=True, capture_output=True)
            wanted = files.copy()
            if case != "damage":
                wanted[frame] = b"C" * 4096
            if case in ("ack", "ok"):
                for path, data in files.items():
                    if path.startswith(("home/", "upper/var/", "upper/etc/")):
                        wanted[f"{generation}/{path}"] = data
                for path in ("upper/keep", "work/old"):
                    if debug(f"stat /{generation}/{path}"):
                        raise RuntimeError("legacy overlay leaked")
            for path, data in wanted.items():
                if debug(f"cat /{path}") != data:
                    raise RuntimeError(f"detached mismatch: {path}")
            for path in (frame, generation, "." + generation + ".partial"):
                present = (
                    path == frame
                    and case != "damage"
                    or path == generation
                    and case in ("ack", "ok")
                )
                if bool(debug(f"stat /{path}")) != present:
                    raise RuntimeError(f"wrong publication: {path}")
        print(name, "passed", flush=True)

    if installer_entry:
        for case in ("auth", "damage", "ack", "ok"):
            disk.write_bytes(seed)
            run(case, readonly=case == "auth")
        return
    for case in ("same-sha", "same-measurement"):
        run(case, readonly=True)
    dirty = bytearray(seed)
    dirty[MIB + 1024 + 96] |= 4
    disk.write_bytes(dirty)
    run("dirty", readonly=True)
    for request in (
        "symlink /home/unsafe /etc/passwd",
        f"mkdir /.{generation}.partial",
        f"mkdir /{generation}",
        f"symlink /{frame} /missing",
    ):
        image.write_bytes(seed[MIB:END])
        debug(request, write=True)
        disk.write_bytes(seed[:MIB] + image.read_bytes() + seed[END:])
        run("unsupported" if "/home/" in request else "conflict", readonly=True)
    for case in ("damage", "linked", "ack", "ok"):
        disk.write_bytes(seed)
        run(case)
        if case in ("linked", "ack"):
            run("conflict", readonly=True)
