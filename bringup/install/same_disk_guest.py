# SPDX-License-Identifier: MIT
"""Two generated six-LUN series. Only the supervisor knows the expected results."""

import argparse
import gzip
import lzma
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installed_guest import require, vm
import installer
from interrupted_guest import disks
from lun_guest import MIB, VERSION, archive
import preserve
from provision import file_hash
from restore import restore_plan
import return_reader_guest as reader
from return_reader_guest import (
    BLOCK,
    CUT,
    DATA,
    END,
    FRAME,
    IMAGES,
    NAMES,
    SIZE,
    TOTAL,
    digest,
    load,
    save,
)
from state_spec import GUARD

SCRIPT = Path(__file__).resolve()
DRIVES = [Path(f"lun{i}.raw") for i in range(6)]
GEOMETRY = IMAGES / "geometry.txt"


def part(index: int) -> bytes:
    return DRIVES[index].read_bytes()[MIB:-MIB]


def protected() -> dict[str, str]:
    result = {}
    for i, p in enumerate(DRIVES):
        m = p.stat()
        require(
            p.is_file() and not p.is_symlink() and m.st_nlink == 1, "private backing"
        )
        with p.open("rb") as f:
            front = f.read(MIB)
            f.seek(-MIB, 2)
            result[str(i)] = f"{m.st_dev}:{m.st_ino}:{m.st_size}:" + digest(
                front + f.read()
            )
        if i not in (0, 4):
            result[NAMES[i]] = file_hash(p)
    return result


def retain() -> None:
    for p in Path.cwd().rglob("*"):
        if p.is_file() and p not in [d.absolute() for d in DRIVES]:
            p.chmod(0o400)
            with p.open("rb") as f:
                os.fsync(f.fileno())
    for directory in (IMAGES, reader.SAVED, FRAME.parent, Path.cwd()):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def create() -> None:
    spec = reader.prepare_pair()
    original = DATA.read_bytes()
    require(
        TOTAL % BLOCK == preserve.CAPACITY % BLOCK == 1_908_736
        and TOTAL % MIB == preserve.CAPACITY % MIB == 860_160,
        "physical remainders",
    )
    paths = disks(Path.cwd(), original[:-MIB])
    marker = os.urandom(2 * MIB)
    for i, path in enumerate(paths):
        if i in (4, 5):
            with path.open("r+b") as f:
                f.seek(MIB)
                f.write(marker if i == 5 else (IMAGES / "boot.img").read_bytes())
        with path.open("rb") as f:
            os.fsync(f.fileno())
        path.chmod(0o400)
    require(
        part(0) == original
        and all(
            part(i) == (IMAGES / f"{NAMES[i]}.img").read_bytes() for i in range(1, 5)
        ),
        "originals",
    )
    save("target", {"geometry": file_hash(GEOMETRY), "other": digest(marker)})
    save(
        "initial",
        {
            "spec": digest(spec),
            "target": file_hash(Path("target")),
            "capture": file_hash(Path("capture")),
            "disks": digest(str(protected()).encode()),
        },
    )
    retain()


def stable() -> None:
    initial = load("initial")
    require(
        initial["disks"] == digest(str(protected()).encode()),
        "backing identity, GPT or companion",
    )
    for name in ("target", "capture"):
        require(file_hash(Path(name)) == initial[name], name)
    require(file_hash(Path("state.spec")) == initial["spec"], "spec")


def context() -> bytes:
    install = load("install")
    require(install["spec"] == load("initial")["spec"], "wrong pair")
    return restore_plan(
        IMAGES,
        load("capture")["installed"],
        Path.cwd(),
        install["final"],
        root=FRAME,
        state_spec_sha256=install["spec"],
    )


def record_used() -> None:
    stable()
    context()
    data = part(0)
    observed = load("observation")
    require(
        observed["userdata"] == digest(data)
        and observed["page"] == digest(GUARD)
        and data[SIZE:] == DATA.read_bytes()[SIZE:]
        and part(4) == reader.paired(),
        "quiescent comparison",
    )
    staged = Path("state.ext4").read_bytes()
    require(
        data[:CUT] != staged[:CUT] and data[CUT:END] != staged[CUT:END],
        "usage across cut",
    )
    save(
        "operation",
        {
            "id": uuid.uuid4().hex,
            "used": observed["userdata"],
            "survivor": observed["survivor"],
            "cut": str(CUT),
            **{
                name: file_hash(Path(name)) for name in ("install", "capture", "target")
            },
        },
    )
    Path("retained.pin").write_text(file_hash(Path("operation")))
    reader.evidence(observed)
    retain()


def admit(phase: str) -> dict[str, bytes]:
    require(not Path("data.receipt").exists(), "already acknowledged")
    observed = load("observation")
    op = reader.evidence(observed)
    if phase == "replay":
        require(reader.classify(observed) == "exact interrupted", "unknown boundary")
    else:
        require(
            observed["userdata"] == op["used"] and observed["page"] == digest(GUARD),
            "used drift",
        )
    require(
        digest(part(0)) == observed["userdata"]
        and digest(part(5)) == observed["other"],
        "post-observation drift",
    )
    stable()
    original = DATA.read_bytes()
    return {
        "context": context(),
        "target": bytes.fromhex(load("target")["other"]),
        "used": bytes.fromhex(op["used"]),
        "survivor": bytes.fromhex(op["survivor"]),
        "restored": installer.sha(original[:CUT]),
        "tail": installer.sha(original[SIZE:]),
        "original": installer.sha(original),
    }


def inputs(phase: str, kernel: Path) -> tuple[Path, dict[str, bytes]]:
    files = {"phase": phase.encode(), "key": os.urandom(32)}
    if phase in ("stage", "boot"):
        image = installer.payload(Path.cwd(), phase == "boot")
        files["wire.plan"] = installer.inspected_plan(
            Path.cwd(),
            FRAME,
            GEOMETRY,
            phase == "boot",
            state_spec_sha256=load("initial")["spec"],
        )
    elif phase == "use":
        files["wire.plan"] = context()
        for name in ("crc32c_generic", "crc16", "mbcache", "jbd2", "ext4"):
            (module,) = (kernel / "usr/lib/modules" / VERSION).rglob(name + ".ko.xz")
            files[name + ".ko"] = lzma.decompress(module.read_bytes())
        image = DATA
    else:
        files.update(admit(phase))
        image = DATA
        raw = installer.plan(DATA, False, GEOMETRY.read_bytes(), bytes(16))
        pos = installer.HEADER.size
        require(
            raw[pos + 32 : pos + 64] == bytes(32)
            and raw[pos : pos + 32] != bytes(32)
            and raw[pos + 64 : pos + 96] != bytes(32)
            and raw[-32:] == installer.sha(DATA.read_bytes()[SIZE:]),
            "data/zero/final placement",
        )
        files["wire.plan"] = raw
    return image, files


def exchange(phase: str, kernel: Path, helper: Path) -> None:
    stable()
    image, files = inputs(phase, kernel)
    init = Path("series.gz")
    entries = [CpioEntry(k, stat.S_IFREG | 0o400, v) for k, v in files.items()]
    init.write_bytes(
        archive(kernel, helper) + gzip.compress(encode_cpio_newc(entries), mtime=0)
    )
    writable = 4 if phase == "boot" else 0
    before = [file_hash(p) for p in DRIVES]
    DRIVES[writable].chmod(0o600)
    command = vm(kernel, DRIVES, init, "")
    for i, arg in enumerate(command):
        if arg.startswith("if=none,") and f"id=d{writable}," not in arg:
            command[i] = arg + ",readonly=on"
    require(sum(a.endswith("readonly=on") for a in command) == 5, "backend protection")
    command[command.index("-serial") + 1] = "file:console"
    command[-1] = command[-1].replace("loglevel=5", "loglevel=7")
    command.extend(
        [
            "-chardev",
            "stdio,id=wire,signal=off",
            "-device",
            "virtio-serial-pci",
            "-device",
            "virtconsole,chardev=wire",
        ]
    )
    disconnected = False
    raw = files["wire.plan"]
    host, peer = socket.socketpair()
    with (
        host,
        peer,
        subprocess.Popen(command, stdin=peer.fileno(), stdout=peer.fileno()) as guest,
    ):
        peer.close()
        try:
            if phase != "use":
                # A ready socket may accept only part of a chunk. Return to
                # installer.send's timed select instead of blocking in os.write.
                host.setblocking(False)
                fd = host.fileno()
                require(installer.read(fd, 6, 60) == b"READY\n", "wire startup")
                try:
                    installer.feed(
                        fd,
                        image,
                        raw,
                        files["key"],
                        phase == "boot",
                        state_spec_sha256=load("initial")["spec"]
                        if phase in ("stage", "boot")
                        else None,
                    )
                except (BrokenPipeError, ConnectionResetError, EOFError):
                    disconnected = True
            require(guest.wait(timeout=90) == 0, "guest exit")
        except Exception:
            print(Path("console").read_text(errors="replace")[-1400:], file=sys.stderr)
            raise
        finally:
            if guest.poll() is None:
                guest.kill()
    DRIVES[writable].chmod(0o400)
    stable()
    require(
        all(file_hash(p) == before[i] for i, p in enumerate(DRIVES) if i != writable),
        "read-only disk changed",
    )
    log = Path("console").read_text(errors="replace")
    require(
        "MULTILUN_PASS" in log and "Power down" in log and "MULTILUN_FAIL" not in log,
        log[-1400:],
    )
    (boot_id,) = re.findall(r"^WIRE_BOOT ([a-f0-9-]+)$", log, re.MULTILINE)
    require(disconnected == (phase in ("cut", "replay")), "unexpected feeder outcome")
    ack = phase in ("stage", "boot", "ack")
    require((f"ACKED {phase}" in log) == ack, "session acknowledgment")
    if phase in ("stage", "boot"):
        require(
            f"INSTALL_READBACK {phase}" in log
            and part(0) == Path("state.ext4").read_bytes() + DATA.read_bytes()[SIZE:],
            "stage",
        )
        if phase == "boot":
            require(part(4) == reader.paired(), "boot padding")
            save("install", {"spec": load("initial")["spec"], "final": digest(raw)})
            retain()
    elif phase == "use":
        require("USED_UNMOUNTED" in log, "unmount")
    else:
        require(
            "EXCLUSION_READBACK" in log and part(4) == reader.paired(),
            "exclusion or boot",
        )
        if phase == "cut":
            require("CUT_READBACK 8388608" in log and "BODY_READBACK" not in log, "cut")
        else:
            require(
                log.index("EXCLUSION_READBACK")
                < log.index("BODY_READBACK")
                < log.index("PAGE_LAST_FULL_READBACK")
                and part(0) == DATA.read_bytes(),
                "full equality",
            )
            require(("VERIFIED_REPLY_LOST" in log) == disconnected, "reply fault")
            if ack:
                Path("data.receipt").write_text(digest(raw))
                retain()
    print(uuid.UUID(boot_id))
    init.unlink()
    Path("console").unlink()


def run(phase: str, *args: str) -> str:
    return subprocess.check_output(
        [sys.executable, "-B", str(SCRIPT), phase, *args], text=True, close_fds=True
    ).strip()


def series(kernel: Path, helper: Path, interrupted: bool) -> None:
    Path(".generated-reader").touch()
    run("create")
    boots: set[str] = set()

    def fresh(phase: str) -> None:
        if phase == "read":
            boot = reader.child(
                "observe", str(kernel), str(helper.with_name("return_reader"))
            )
            Path("reader.gz").unlink()
            Path("console").unlink()
        else:
            boot = run(phase, str(kernel), str(helper))
        require(boot not in boots and bool(uuid.UUID(boot)), "reused boot")
        boots.add(boot)
        print(phase, "passed", flush=True)

    for phase in ("stage", "boot", "use", "read"):
        fresh(phase)
    run("record")
    if interrupted:
        fresh("cut")
        Path("observation").unlink()
        fresh("read")
        require(reader.child("classify") == "exact interrupted", "cut classification")
        run("controls")
        fresh("replay")
    else:
        fresh("ack")
    Path("observation").unlink()
    fresh("read")
    run("confirm")
    require(Path("data.receipt").exists() != interrupted, "receipt status")
    print(
        "complete original;",
        "reply lost" if interrupted else "acknowledged",
        flush=True,
    )


def controls() -> None:
    retained = Path("withheld")
    for name, reason in (("operation", "operation"), ("install", "install")):
        path = Path(name)
        path.rename(retained)
        fields = load("withheld")
        fields["id" if name == "operation" else "final"] = "0" * 64
        save(name, fields)
        require(reader.child("classify") == "unknown:" + reason, reason)
        path.unlink()
        retained.rename(path)
    # Detached measurements from the actual cut. No backing is edited.
    data = part(0)
    original = DATA.read_bytes()
    for field, value, reason in [
        (
            "survivor",
            digest(original[CUT : CUT + BLOCK] + data[CUT + BLOCK : END]),
            "body",
        ),
        ("page", digest(GUARD), "lost exclusion"),
        ("restored", digest(data[: CUT - 1] + b"?"), "body"),
        ("other", digest(os.urandom(2 * MIB)), "target witness"),
    ]:
        path = Path("observation")
        path.rename(retained)
        observed = load("withheld")
        observed[field] = value
        save("observation", observed)
        require(reader.child("classify") == "unknown:" + reason, field)
        path.unlink()
        retained.rename(path)
    admit("replay")
    print("evidence, body, lost arm, unknown cut and target refused", file=sys.stderr)


def main() -> None:
    os.umask(0o077)
    if sys.argv[1:2] and not sys.argv[1].startswith("-"):
        require(
            Path(".generated-reader").is_file()
            and not Path.cwd().stat().st_mode & 0o077,
            "private fixture",
        )
        for fd in Path("/proc/self/fd").iterdir():
            if fd.exists():
                require(
                    not fd.resolve().is_relative_to(Path.cwd()),
                    "inherited fixture file",
                )
        match sys.argv[1]:
            case "create":
                create()
            case "record":
                record_used()
            case "controls":
                controls()
            case "confirm":
                stable()
                observed = load("observation")
                reader.evidence(observed)
                require(
                    observed["userdata"] == file_hash(DATA)
                    and observed["page"] == digest(DATA.read_bytes()[END:SIZE])
                    and observed["tail"] == digest(DATA.read_bytes()[SIZE:]),
                    "final readback",
                )
                if Path("data.receipt").exists():
                    raw = installer.plan(DATA, False, GEOMETRY.read_bytes(), bytes(16))
                    require(
                        Path("data.receipt").read_text() == digest(raw),
                        "receipt mismatch",
                    )
                else:
                    require(
                        reader.classify(observed) == "complete bytes; no receipt",
                        "missing reply",
                    )
            case _:
                exchange(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "helper", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    origin = Path.cwd()
    for interrupted in (False, True):
        with tempfile.TemporaryDirectory(dir=args.work.resolve()) as tmp:
            kernel, helper = args.kernel.resolve(), args.helper.resolve()
            os.chdir(tmp)
            try:
                series(kernel, helper, interrupted)
            finally:
                os.chdir(origin)


if __name__ == "__main__":
    main()
